module;
#include "app_window.h"

export module desktop.slint;

export namespace slint {
    using ::slint::CloseRequestResponse;
    using ::slint::ComponentWeakHandle;
    using ::slint::EventLoopMode;
    using ::slint::FilterModel;
    using ::slint::GraphicsAPI;
    using ::slint::RenderingState;
    using ::slint::SharedString;
    using ::slint::SortModel;
    using ::slint::Timer;
    using ::slint::TimerMode;
    using ::slint::VectorModel;
    using ::slint::invoke_from_event_loop;
    using ::slint::quit_event_loop;
    using ::slint::run_event_loop;
    using ::slint::set_xdg_app_id;
}

export namespace nexus_ui {
    using ::nexus_ui::AccentPreset;
    using ::nexus_ui::ActiveConnectionItem;
    using ::nexus_ui::AppWindow;
    using ::nexus_ui::CommandPaletteState;
    using ::nexus_ui::ControlInspectState;
    using ::nexus_ui::DnsAnswerRow;
    using ::nexus_ui::DnsRuleDraft;
    using ::nexus_ui::EndpointDraft;
    using ::nexus_ui::I18n;
    using ::nexus_ui::KeyBinding;
    using ::nexus_ui::LanguagePreference;
    using ::nexus_ui::LiveRuleRow;
    using ::nexus_ui::LogLineItem;
    using ::nexus_ui::Motion;
    using ::nexus_ui::OutboundMemberItem;
    using ::nexus_ui::OutboundNodeDraft;
    using ::nexus_ui::PaletteItem;
    using ::nexus_ui::PickerChoiceItem;
    using ::nexus_ui::PolicyGroupDraft;
    using ::nexus_ui::RouteRuleDraft;
    using ::nexus_ui::Shortcuts;
    using ::nexus_ui::TelemetryWaveState;
    using ::nexus_ui::Theme;
    using ::nexus_ui::ThemePreference;
    using ::nexus_ui::ToastState;
    using ::nexus_ui::TooltipState;
    using ::nexus_ui::WorkspaceGroupRow;
    using ::nexus_ui::WorkspaceProfileRow;
    using ::nexus_ui::WorkspaceRawConfigRow;
    using ::nexus_ui::WorkspaceRoutingRow;
    using ::nexus_ui::WorkspaceRuleRow;
    using ::nexus_ui::WorkspaceRuleSetRow;
    using ::nexus_ui::WorkspaceState;
    using ::nexus_ui::WorkspaceSubRow;
}
