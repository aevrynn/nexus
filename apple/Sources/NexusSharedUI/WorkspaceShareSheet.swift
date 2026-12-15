#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Bento share-link import modal wrapped in `NavigationStack`.
internal struct ShareLinkImportSheet: View {
    @Binding var shareLinkInput: String
    let onCancel: () -> Void
    let onImport: (String) -> Void
    @FocusState private var isLinkFieldFocused: Bool
    @Environment(\.nexusTheme) private var theme

    private var trimmedInput: String {
        shareLinkInput.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 8) {
                        Image(systemName: "link.badge.plus")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(theme.accentText)
                            .frame(width: 30, height: 30)
                            .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Circle())
                            .accessibilityHidden(true)
                        Text("支持 VLESS / Trojan / Shadowsocks / Hysteria2 等链接")
                            .font(.caption)
                            .foregroundStyle(theme.secondaryInk)
                        Spacer(minLength: 4)
                        Button {
                            if let clip = NexusByteFormat.readClipboardString(), !clip.isEmpty {
                                shareLinkInput = clip
                            }
                        } label: {
                            Label("粘贴", systemImage: "doc.on.clipboard")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(theme.accentText)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                        }
                        .buttonStyle(NexusPillButtonStyle())
                    }

                    NexusBentoInsetGroup(padding: 12) {
                        TextField("粘贴节点分享链接…", text: $shareLinkInput)
                            .textFieldStyle(.plain)
                            .font(.caption.monospaced())
                            .focused($isLinkFieldFocused)
                            .onSubmit {
                                if !trimmedInput.isEmpty { onImport(shareLinkInput) }
                            }
                            .accessibilityLabel("节点链接")
                    }
                }
                .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
                Spacer(minLength: 0)
            }
            .padding()
            .background(theme.canvasBackground)
            .navigationTitle("导入节点")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", action: onCancel)
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        onImport(shareLinkInput)
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(trimmedInput.isEmpty)
                }
            }
            .onAppear {
                isLinkFieldFocused = true
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 200)
        #endif
    }
}

/// FlClash Bento modal editor for creating a Policy Group (`策略组`) with virtualized member selection.
internal struct GroupEditorSheet: View {
    let workspace: WorkspaceDocument
    let onSave: (WorkspaceGroup) -> Void
    let onCancel: () -> Void

    @State private var name: String = ""
    @State private var mode: String = "selector"
    @State private var subscriptionFilter: String = "*"
    @State private var includeRegex: String = ""
    @State private var excludeRegex: String = ""
    @State private var staticMembers: [String] = []
    @State private var probeExpectedStatus: String = ""
    @State private var showMemberPicker: Bool = false
    @Environment(\.nexusTheme) private var theme

    private let modes = ["selector", "url-test", "fallback", "load-balance"]

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 12) {
                        NexusBentoInsetGroup {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("策略组名称")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(theme.secondaryInk)
                                TextField("例如：香港专线", text: $name)
                                    .textFieldStyle(.plain)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 8)
                                    .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            }

                            VStack(alignment: .leading, spacing: 6) {
                                Text("选择模式")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(theme.secondaryInk)
                                ScrollView(.horizontal) {
                                    HStack(spacing: 6) {
                                        ForEach(modes, id: \.self) { m in
                                            let selected = mode == m
                                            Button {
                                                mode = m
                                            } label: {
                                                Text(NexusDisplayCopy.groupModeTitle(m))
                                                    .font(.caption.weight(selected ? .bold : .semibold))
                                                    .foregroundStyle(selected ? theme.accentFillInk : theme.secondaryInk)
                                                    .padding(.horizontal, 11)
                                                    .padding(.vertical, 6)
                                                    .background(selected ? theme.accentFill : theme.cardSurface, in: Capsule())
                                            }
                                            .buttonStyle(NexusPillButtonStyle())
                                            .accessibilityAddTraits(selected ? .isSelected : [])
                                        }
                                    }
                                }
                                .scrollIndicators(.hidden)
                            }

                            if mode != "selector" {
                                TextField("探活期望状态码（可选，如 200-399 / 204）", text: $probeExpectedStatus)
                                    .textFieldStyle(.plain)
                                    .font(.caption.monospaced())
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 8)
                                    .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            }
                        }

                        NexusBentoInsetGroup {
                            HStack {
                                Text("订阅筛选")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(theme.secondaryInk)
                                Spacer()
                                Picker("订阅", selection: $subscriptionFilter) {
                                    Text("全部订阅").tag("*")
                                    Text("无").tag("")
                                    ForEach(workspace.subscriptions) { sub in
                                        Text(sub.displayName).tag(sub.id)
                                    }
                                }
                                .labelsHidden()
                            }

                            TextField("包含正则（可选）", text: $includeRegex)
                                .textFieldStyle(.plain)
                                .font(.caption.monospaced())
                                .padding(.horizontal, 10)
                                .padding(.vertical, 8)
                                .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                            TextField("排除正则（可选）", text: $excludeRegex)
                                .textFieldStyle(.plain)
                                .font(.caption.monospaced())
                                .padding(.horizontal, 10)
                                .padding(.vertical, 8)
                                .background(theme.cardSurface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                            HStack {
                                Text("静态成员")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(theme.secondaryInk)
                                Spacer()
                                Button {
                                    showMemberPicker = true
                                } label: {
                                    HStack(spacing: 4) {
                                        Text("已选 \(staticMembers.count) 项")
                                            .font(.caption.weight(.bold).monospacedDigit())
                                        Image(systemName: "chevron.right")
                                            .font(.caption2)
                                    }
                                    .foregroundStyle(theme.accentText)
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 6)
                                    .background(theme.accentFill.opacity(theme.pillFillOpacity), in: Capsule())
                                }
                                .buttonStyle(NexusPillButtonStyle())
                            }
                        }
                    }
                    .bentoCard(padding: 18, cornerRadius: NexusCornerRadius.bento)
                }
                .padding()
            }
            .background(theme.canvasBackground)
            .navigationTitle("新建策略组")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("创建") {
                        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                        let id = WorkspaceTagGenerator.makeFreshV2ID(
                            prefix: "grp_",
                            existing: Set(workspace.groups.map(\.id))
                        )
                        var filters: [WorkspaceGroupFilter] = []
                        if !subscriptionFilter.isEmpty {
                            filters.append(WorkspaceGroupFilter(
                                subscriptionId: subscriptionFilter,
                                includeRegex: includeRegex.trimmingCharacters(in: .whitespacesAndNewlines),
                                excludeRegex: excludeRegex.trimmingCharacters(in: .whitespacesAndNewlines)
                            ))
                        }
                        let grp = WorkspaceGroup(
                            id: id,
                            name: cleanName.isEmpty ? "策略组" : cleanName,
                            mode: mode,
                            staticMembers: staticMembers,
                            filters: filters,
                            probe: WorkspaceGroupProbe(
                                expectedStatus: probeExpectedStatus.trimmingCharacters(in: .whitespacesAndNewlines)
                            ),
                            sortOrder: workspace.groups.count
                        )
                        onSave(grp)
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .sheet(isPresented: $showMemberPicker) {
                VirtualizedTargetPickerSheet(
                    title: "选择成员",
                    options: TargetPickerOption.allTargets(from: workspace),
                    selectedIds: staticMembers,
                    allowsMultiple: true,
                    onConfirm: { ids in
                        staticMembers = ids
                        showMemberPicker = false
                    },
                    onCancel: { showMemberPicker = false }
                )
            }
        }
        #if os(macOS)
        .frame(minWidth: 440, minHeight: 380)
        #endif
    }
}
#endif
