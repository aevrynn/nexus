import { followOperation, nexusApi } from './api.ts';
import { normalizeRestartReasons } from './components/runtime-health.ts';
import type {
  HealthResponse,
  OperationResponse,
  ReloadResponse,
  RuntimeComponents,
  StatusResponse,
} from './types.ts';

export interface ReloadOutcome {
  state: string;
  operation_id?: number;
  restart_required: boolean;
  restart_reasons: string[];
  reason?: string;
}

export class RuntimeHealthTracker {
  components: RuntimeComponents | null = null;
  restartRequired = false;
  restartReasons: string[] = [];
  private lastInstance = '';
  private stickyRestartGen: string | null = null;

  private syncRestart(
    required: boolean,
    reasons?: readonly string[],
    stickyGen?: string | null,
    instance?: string,
    gen?: string,
  ): void {
    if (required) {
      this.restartRequired = true;
      this.restartReasons = normalizeRestartReasons(reasons);
      this.stickyRestartGen = stickyGen ?? null;
      return;
    }
    const keepSticky =
      stickyGen === undefined &&
      this.stickyRestartGen !== null &&
      (instance === undefined || instance === this.lastInstance) &&
      (gen === undefined || gen === this.stickyRestartGen);
    if (!keepSticky) {
      this.stickyRestartGen = null;
      this.restartRequired = false;
      this.restartReasons = [];
    }
  }

  ingestStatus(s: StatusResponse): void {
    if (s.components) this.components = s.components;
    if (typeof s.restart_required === 'boolean') {
      this.syncRestart(s.restart_required, s.restart_reasons, undefined, s.instance, s.control_generation);
    }
    if (s.instance) this.lastInstance = s.instance;
  }

  ingestHealth(h: HealthResponse): void {
    if (h.components) this.components = h.components;
    if (typeof h.restart_required === 'boolean') {
      this.syncRestart(h.restart_required, h.restart_reasons);
    }
    if (h.instance) this.lastInstance = h.instance;
  }

  applyReload(res: ReloadResponse, currentStatus: StatusResponse | null): void {
    if (res.restart_required) {
      const sticky = res.error?.code === 'reload-unavailable' ? (currentStatus?.control_generation ?? '') : null;
      if (sticky !== null && currentStatus?.instance) this.lastInstance = currentStatus.instance;
      this.syncRestart(true, res.restart_reasons, sticky);
    } else if (res.state === 'succeeded') {
      this.syncRestart(false, [], null);
    }
  }

  applyOperation(op: OperationResponse): void {
    if (op.restart_required) this.syncRestart(true, op.restart_reasons, null);
    else if (op.state === 'succeeded') this.syncRestart(false, [], null);
  }
}

export async function runReloadWithPoll(
  tracker: RuntimeHealthTracker,
  currentStatus: StatusResponse | null,
  onUpdate: () => void,
  opts?: { maxPolls?: number; pollDelayMs?: number },
): Promise<ReloadOutcome> {
  const res = await nexusApi.reload();
  tracker.applyReload(res, currentStatus);
  onUpdate();
  const maxPolls = opts?.maxPolls ?? 15;
  const pollDelayMs = opts?.pollDelayMs ?? 250;
  if (!res.restart_required && res.state === 'pending' && res.operation_id) {
    const op = await followOperation(res.operation_id, 'reload', {
      maxPolls, pollDelayMs, update: (value) => { tracker.applyOperation(value); onUpdate(); },
    }).catch(() => undefined);
    if (op) return {
      state: op.state,
      operation_id: op.id,
      restart_required: op.restart_required,
      restart_reasons: normalizeRestartReasons(op.restart_reasons),
      reason: op.reason,
    };
  }
  return {
    state: res.state,
    operation_id: res.operation_id,
    restart_required: Boolean(res.restart_required),
    restart_reasons: normalizeRestartReasons(res.restart_reasons),
    reason: res.error?.message || res.detail,
  };
}
