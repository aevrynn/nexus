#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Cross-platform matte-instrument modal sheet for creating & editing manual proxy nodes
/// (`outbounds {}`) and L3 endpoints (`endpoints {}`), plus one-click `.ovpn` import.
public struct NodeEndpointEditorSheet: View {
    public let workspace: WorkspaceDocument
    public let editingOutbound: WorkspaceOutbound?
    public let onSave: (WorkspaceOutbound) -> Void
    public let onCancel: () -> Void

    @State private var draft: NodeEndpointDraft
    @State private var showOvpnImporter: Bool = false
    @Environment(\.nexusTheme) private var theme

    public init(
        workspace: WorkspaceDocument,
        editingOutbound: WorkspaceOutbound? = nil,
        initialCategory: WorkspaceNodeCategory = .proxy,
        onSave: @escaping (WorkspaceOutbound) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.workspace = workspace
        self.editingOutbound = editingOutbound
        self.onSave = onSave
        self.onCancel = onCancel
        self._draft = State(initialValue: NodeEndpointDraft(editing: editingOutbound, initialCategory: initialCategory))
    }

    private var availableProtocols: [WorkspaceNodeProtocol] {
        draft.category == .l3Endpoint
            ? WorkspaceNodeProtocol.l3EndpointProtocols
            : WorkspaceNodeProtocol.proxyProtocols
    }

    private var availableDetours: [WorkspaceOutbound] {
        let currentId = draft.existingId ?? ""
        return workspace.outbounds.filter { ob in
            guard ob.id != currentId else { return false }
            if !currentId.isEmpty && workspace.wouldCreateDetourCycle(outboundId: currentId, targetId: ob.id) {
                return false
            }
            return true
        }
    }

    public var body: some View {
        let candidate = draft.buildOutbound()
        let errors = WorkspaceNodeValidator.validate(candidate, in: workspace)
        let detours = availableDetours
        NavigationStack {
            Form {
                if !errors.isEmpty {
                    Section {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(errors.prefix(3)), id: \.self) { err in
                                Label(err.localizedDescription, systemImage: "exclamationmark.triangle.fill")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(theme.danger)
                            }
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            theme.danger.opacity(theme.pillFillOpacity),
                            in: RoundedRectangle(cornerRadius: NexusCornerRadius.proxyCard, style: .continuous)
                        )
                    }
                    #if os(iOS)
                    .listRowBackground(Color.clear)
                    #endif
                }

                Section {
                    if editingOutbound == nil {
                        HStack(spacing: 4) {
                            ForEach(WorkspaceNodeCategory.allCases) { cat in
                                let selected = draft.category == cat
                                Button {
                                    guard cat != draft.category else { return }
                                    draft.category = cat
                                    let nextProto: WorkspaceNodeProtocol = cat == .l3Endpoint ? .wireguard : .vless
                                    draft.switchProtocol(to: nextProto)
                                } label: {
                                    Text(cat.displayTitle)
                                        .font(.caption.weight(selected ? .bold : .semibold))
                                        .foregroundStyle(selected ? theme.accentFillInk : theme.secondaryInk)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 7)
                                        .background(selected ? theme.accentFill : Color.clear, in: Capsule())
                                }
                                .buttonStyle(NexusPillButtonStyle())
                                .accessibilityAddTraits(selected ? .isSelected : [])
                            }
                        }
                        .padding(3)
                        .background(theme.wellSurface, in: Capsule())
                    } else {
                        HStack {
                            Text("类别")
                            Spacer()
                            NexusCapsuleBadge(draft.category.displayTitle, tint: theme.secondaryInk, fill: theme.wellSurface)
                        }
                    }

                    Picker("协议", selection: Binding(
                        get: { draft.proto },
                        set: { draft.switchProtocol(to: $0) }
                    )) {
                        ForEach(availableProtocols) { proto in
                            Text(proto.displayTitle).tag(proto)
                        }
                    }
                    .disabled(editingOutbound != nil)

                    if draft.proto == .openvpnClient {
                        Button {
                            showOvpnImporter = true
                        } label: {
                            Label("导入 .ovpn…", systemImage: "doc.badge.plus")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(theme.accentText)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 7)
                                .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                        }
                        .buttonStyle(NexusPillButtonStyle())
                    }
                } header: {
                    HStack(spacing: 6) {
                        Text("协议")
                        NexusCapsuleBadge(draft.proto.displayTitle, tint: theme.accentText, fill: theme.accentFill.opacity(theme.pillFillOpacity))
                    }
                }
                #if os(iOS)
                .listRowBackground(theme.cardSurface)
                #endif

                Section("基础") {
                    TextField("名称", text: $draft.name)
                    if draft.proto != .tailscale {
                        TextField(draft.proto == .tor ? "本地地址" : "地址", text: $draft.server)
                        TextField("端口", text: $draft.portText)
                    }
                    if draft.proto != .tailscale && !detours.isEmpty {
                        Picker("前置出站", selection: $draft.detourTarget) {
                            Text("无").tag("")
                            ForEach(detours) { ob in
                                Text(ob.displayName).tag(ob.id)
                            }
                        }
                    }
                }
                #if os(iOS)
                .listRowBackground(theme.cardSurface)
                #endif

                if draft.proto != .tor {
                    NodeEndpointProtocolFieldsSection(draft: $draft)
                }

                if draft.proto.supportsTls {
                    NodeEndpointTlsSection(draft: $draft)
                }
                if draft.proto.supportsTransport {
                    NodeEndpointTransportSection(draft: $draft)
                }
                if draft.proto.supportsMultiplex {
                    NodeEndpointMultiplexSection(draft: $draft)
                }
                if draft.proto.isL3Endpoint {
                    NodeEndpointL3OptionsSection(draft: $draft)
                }
            }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
            .background(theme.canvasBackground)
            .navigationTitle(editingOutbound == nil ? "新建出站" : "编辑出站")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", action: onCancel)
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(editingOutbound == nil ? "创建" : "保存") {
                        onSave(candidate)
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!errors.isEmpty)
                }
            }
            .sheet(isPresented: $showOvpnImporter) {
                OvpnImportSheet(
                    onImport: { rawText, suggestedName in
                        if let parsed = try? OvpnImportParser.parse(rawText, suggestedName: suggestedName) {
                            var loaded = NodeEndpointDraft(editing: parsed.outbound)
                            loaded.stableId = draft.stableId
                            loaded.existingId = draft.existingId
                            loaded.existingTag = draft.existingTag
                            loaded.existingSubscriptionId = draft.existingSubscriptionId
                            loaded.existingPinned = draft.existingPinned
                            loaded.existingSortOrder = draft.existingSortOrder
                            if !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                loaded.name = draft.name
                            }
                            draft = loaded
                        }
                        showOvpnImporter = false
                    },
                    onCancel: { showOvpnImporter = false }
                )
            }
        }
        #if os(macOS)
        .frame(minWidth: 500, minHeight: 540)
        #endif
    }
}
#endif
