namespace Xingzhou.Desktop;

public partial class Shell
{
#if !XZ_LAB
    string managementIdentity = "",
           managementHosts = DeployTarget.DefaultHosts,
           managementUser = "root",
           managementSshPort = "22",
           managementTlsSni = DeployTarget.DefaultTlsSni,
           managementTlsWanDev = "";
    DeploymentPlan? previewDeployment;
    TlsMemberListResult? previewMemberList;
    SavedServerTarget[]? previewSavedTargets;
    bool previewBeginnerMode;
    string? previewHostOverride;
    PortProbeResult? previewPreProbe;
    PortProbeResult? previewPostProbe;
    SshBootstrapResult? previewBootstrapResult;
    SshBootstrapResult? lastBootstrapResult;
    string lastBootstrapHost = "";
    int lastBootstrapSshPort;
    bool lastSshPasswordLocked;
    string lastSshLockedHost = "";
    int lastSshLockedPort;
#endif
    void ServerPage()
    {
#if XZ_LAB
        Say("验收工具不提供远程部署。");
#else
        bool autoIssueCarpool = !preview && pendingCarpoolIssue;
        pendingCarpoolIssue = false;
        bool openNewWizard = !autoIssueCarpool && !preview && serverPageOpenNewWizard;
        serverPageOpenNewWizard = false;
        var initialPlan = preview ? previewDeployment : null;
        int initialProtocol = openNewWizard
            ? (int)Protocol.AnyTls
            : initialPlan != null
                ? initialPlan.Target.Mode switch { "awg" => 1, "tls" => 3, _ => 0 }
                : (preview && previewBeginnerMode
                    ? (int)Protocol.AnyTls
                    : (Selected != null ? (int)Selected.Protocol : (int)Protocol.AnyTls));
        string initialHost = openNewWizard
            ? ""
            : preview && previewHostOverride != null
                ? previewHostOverride
                : initialPlan != null
                    ? initialPlan.Target.Host
                    : (Selected?.Host ?? "");
        int initialPort = openNewWizard
            ? 443
            : initialPlan != null
                ? initialPlan.Target.Port
                : preview && previewBeginnerMode
                    ? 443
                    : Selected?.Protocol switch
                    {
                        Protocol.Tcp => 51820,
                        Protocol.AnyTls => Selected.Port,
                        Protocol.WireGuard or Protocol.AmneziaWG => Selected.Port,
                        _ => 443
                    };
        string initialSni = openNewWizard || (preview && previewBeginnerMode)
            ? DeployTarget.DefaultTlsSni
            : initialPlan is { Target.Mode: "tls" }
                ? initialPlan.Target.EffectiveSni
                : Selected?.Protocol == Protocol.AnyTls && Validation.IsPublicRealitySni(Selected.TlsSni)
                    ? Selected.TlsSni
                    : (Validation.IsPublicRealitySni(managementTlsSni) ? managementTlsSni : DeployTarget.DefaultTlsSni);
        string initialWanDev = openNewWizard || (preview && previewBeginnerMode)
            ? ""
            : initialPlan is { Target.Mode: "tls" } ? initialPlan.Target.WanDev : managementTlsWanDev;

        int authMode = openNewWizard || (preview && previewBeginnerMode)
            ? 0
            : initialPlan != null || !string.IsNullOrWhiteSpace(managementIdentity)
                ? 1
                : 0;
        bool tlsAdvancedExpanded =
            !string.Equals(initialSni, DeployTarget.DefaultTlsSni, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrWhiteSpace(initialWanDev);
        bool runningConfigExpanded = false;

        var (hostBox, host, _) = PlaceholderInput("云商面板显示的公网 IPv4", 15, 38);
        host.FontSize = 14;
        host.Text = initialHost;
        AutomationProperties.SetName(host, "服务器 IPv4");

        var user = Input(openNewWizard ? "root" : managementUser, 32);
        var sshPort = Input(openNewWizard ? "22" : managementSshPort, 5);
        sshPort.ToolTip = "Vultr / 阿里云 / 腾讯云多为 22；丽萨等请看面板自定义端口（如 19255）";
        var port = Input(initialPort.ToString(CultureInfo.InvariantCulture), 5);
        port.ToolTip = "AnyTLS 默认 443，如遇国内阻断可改 8443";
        var protocol = Dropdown(["WireGuard", "AmneziaWG", "纯 TCP · SSH", "AnyTLS (TD-TLS-1 · BBR)"], initialProtocol);
        var identity = Input(openNewWizard ? "" : managementIdentity, 1024);
        var known = Input(preview || openNewWizard ? "" : managementHosts, 1024);
        var sni = Input(initialSni, 253);
        var (wanBox, wanDev, _) = PlaceholderInput("自动识别（默认）", 32, 38);
        wanDev.FontSize = 14;
        wanDev.Text = initialWanDev;
        AutomationProperties.SetName(wanDev, "遥测网卡");

        var (pwdBox, initialPwd, _) = PlaceholderPassword("粘贴云商面板提供的一次性初始密码", 256, 38);
        AutomationProperties.SetName(initialPwd, "云商一次性初始密码");
        initialPwd.ToolTip = "仅经 Windows 一次性命名管道在内存中传递给 OpenSSH，转密钥后立即清零销毁，绝不落盘。";

        var lockPasswordCheck = new CheckBox
        {
            Content = "验证密钥可用后自动关闭 SSH 密码登录（防暴力破解 · 强烈推荐）",
            IsChecked = true,
            FontSize = 12.6,
            Foreground = BrushOf(Ink),
            VerticalContentAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 6, 0, 0),
            ToolTip = "仅在纯 Ed25519 密钥免密登录实测通过后才关闭密码登录，并在重载 sshd 后二次验证，防锁死。"
        };
        AutomationProperties.SetName(lockPasswordCheck, "验证密钥可用后自动关闭 SSH 密码登录");

        identity.ToolTip = "私钥文件仅由本机 OpenSSH 读取。";
        known.ToolTip = "请使用已核对过主机指纹的 known_hosts 文件。";
        sni.ToolTip = "REALITY 伪装目标公网域名（默认 www.apple.com，无需购买域名，主动探测自动透明回落真实大站）";
        wanDev.ToolTip = "留空将自动读取服务器默认路由网卡，用于精确上报内核 fq 队列遥测";

        var details = Stack();
        var manager = new Deployment(storage, parts, arch => Deployment.Embedded(typeof(App).Assembly, arch));
        var targetStore = new ServerTargetStore(storage);
        SavedServerTarget[] savedTargets;
        if (preview)
        {
            savedTargets = previewSavedTargets ?? [];
        }
        else
        {
            try { savedTargets = targetStore.LoadAll(); }
            catch { savedTargets = []; }
        }
        DeploymentPlan? checkedPlan = initialPlan;
        TlsMemberListResult? memberList = preview ? previewMemberList : null;
        string? memberListServerId = preview ? initialPlan?.Remote.ID : null;
        bool memberLoading = false;
        string? memberError = null;
        int memberRequestGen = 0;

        PortProbeResult? preProbeResult = preview ? previewPreProbe : null;
        bool preProbeLoading = false;
        int preProbeGen = 0;

        PortProbeResult? postProbeResult = preview ? previewPostProbe : null;
        bool postProbeLoading = false;
        int postProbeGen = 0;

        string bundle = typeof(App).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.9.7";

        bool IsTargetActiveServer(string? targetHost) =>
            session != null && NodeSwitchPolicy.IsHostUsedBySession(targetHost, activePrimaryNode, activeSecondaryNode);

        string DeriveServerTargetLabel(DeployTarget target, DeploymentPlan? plan = null)
        {
            var matched = nodes.Values.FirstOrDefault(n =>
                    string.Equals(n.Host, target.Host, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(n.Mode, target.Mode, StringComparison.OrdinalIgnoreCase) &&
                    n.Port == target.Port)
                ?? nodes.Values.FirstOrDefault(n =>
                    string.Equals(n.Host, target.Host, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(n.Mode, target.Mode, StringComparison.OrdinalIgnoreCase));
            string raw = matched?.Name
                ?? (!string.IsNullOrWhiteSpace(plan?.Name) ? plan.Name : target.Host);
            raw = (raw ?? target.Host).Trim();
            return raw.Length > 40 ? raw[..40].TrimEnd() : raw;
        }

        void SaveTargetToStore(DeployTarget target, DeploymentPlan? plan = null)
        {
            if (preview) return;
            try { savedTargets = targetStore.Upsert(target, DeriveServerTargetLabel(target, plan)); }
            catch { }
        }

        void ResetMembers()
        {
            memberRequestGen++;
            memberList = null;
            memberListServerId = null;
            memberLoading = false;
            memberError = null;
        }

        void ResetProbes()
        {
            preProbeGen++;
            preProbeResult = null;
            preProbeLoading = false;
            postProbeGen++;
            postProbeResult = null;
            postProbeLoading = false;
        }

        Node? GetPolicyDonor() =>
            Selected is { } donor && (donor.Apps.Length > 0 || donor.Sites.Length > 0) ? donor : null;

        bool MatchesCurrentTarget(string h, int sp) =>
            string.Equals(host.Text.Trim(), h, StringComparison.Ordinal) &&
            int.TryParse(sshPort.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int curSp) &&
            curSp == sp;

        SshBootstrapResult? ActiveBootstrapResult()
        {
            if (preview && previewBootstrapResult != null) return previewBootstrapResult;
            if (lastBootstrapResult != null && MatchesCurrentTarget(lastBootstrapHost, lastBootstrapSshPort))
                return lastBootstrapResult;
            return null;
        }

        bool IsSshLockedForCurrent()
        {
            if (ActiveBootstrapResult() is { PasswordAuthLocked: true }) return true;
            return lastSshPasswordLocked && MatchesCurrentTarget(lastSshLockedHost, lastSshLockedPort);
        }

        DeployTarget ReadTarget()
        {
            int parsedSshPort = Validation.Number(sshPort.Text, 1, 65535, "SSH 端口");
            if (protocol.SelectedIndex == 3)
            {
                int parsedTlsPort = Validation.Number(port.Text, 1, 65535, "TCP 端口");
                if (parsedTlsPort == 22) throw new InputError("TCP 端口不能使用 22（保留给 SSH）。");
                return new DeployTarget(
                    host.Text.Trim(), parsedSshPort, user.Text.Trim(), identity.Text.Trim(), known.Text.Trim(),
                    "tls", parsedTlsPort, sni.Text.Trim(), wanDev.Text.Trim());
            }
            return new DeployTarget(
                host.Text.Trim(), parsedSshPort, user.Text.Trim(), identity.Text.Trim(), known.Text.Trim(),
                protocol.SelectedIndex == 0 ? "wg" : "awg", Validation.Number(port.Text, 1024, 65535, "UDP 端口"));
        }

        void Remember()
        {
            managementIdentity = identity.Text.Trim();
            managementHosts = known.Text.Trim();
            managementUser = user.Text.Trim();
            managementSshPort = sshPort.Text.Trim();
            if (protocol.SelectedIndex == 3)
            {
                string trimmedSni = sni.Text.Trim();
                managementTlsSni = trimmedSni == "" ? DeployTarget.DefaultTlsSni : trimmedSni;
                managementTlsWanDev = wanDev.Text.Trim();
            }
        }

        Button FilePicker(TextBox box, string caption) => Btn("选择", () => Try(() =>
        {
            var file = Choose(caption, "全部文件 (*.*)|*.*", Path.GetDirectoryName(DeployTarget.DefaultHosts));
            if (file != null) box.Text = file;
        }));

        // ---- Top 4-Step Visual Progress Stepper ----
        var stepperHost = new Border
        {
            Background = BrushOf("#FFFFFF"),
            BorderBrush = BrushOf(Light),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(14, 8, 14, 8),
            Margin = new Thickness(0, 0, 0, 8)
        };

        void UpdateStepper(bool isTls)
        {
            bool hasHost = Validation.IsV4(host.Text.Trim()) &&
                           int.TryParse(sshPort.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int spVal) &&
                           spVal is >= 1 and <= 65535 &&
                           !string.IsNullOrWhiteSpace(user.Text);
            bool hasKeyReady = checkedPlan != null ||
                               ActiveBootstrapResult() != null ||
                               (authMode == 1 && !string.IsNullOrWhiteSpace(identity.Text) && !string.IsNullOrWhiteSpace(known.Text));
            bool deployedRunning = checkedPlan is { Remote: { Running: true, CanClaim: false } };
            bool portVerified = isTls
                ? postProbeResult is { Status: PortProbeStatus.TlsMatched }
                : deployedRunning;

            int activeStep;
            if (deployedRunning && portVerified) activeStep = 4;
            else if (deployedRunning) activeStep = 3;
            else if (checkedPlan != null || hasKeyReady) activeStep = 2;
            else if (hasHost) activeStep = 1;
            else activeStep = 0;

            string[] names = isTls
                ? ["填服务器信息", "初始化安全密钥", "部署 AnyTLS", "校验端口并连接"]
                : ["填服务器信息", "初始化安全密钥", "部署网关", "完成并连接"];

            var grid = new Grid();
            for (int i = 0; i < 4; i++)
            {
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                if (i < 3)
                    grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 14 });
            }

            for (int i = 0; i < 4; i++)
            {
                bool done = i < activeStep;
                bool currentStep = i == activeStep || (activeStep >= 4 && i == 3);
                string circleBg = done ? "#0E6F5E" : currentStep ? Green : "#EAF0F2";
                string circleFg = done || currentStep ? "#FFFFFF" : "#6D838C";
                string textColor = done ? "#0E6F5E" : currentStep ? Ink : "#6D838C";

                var circle = new Border
                {
                    Width = 20,
                    Height = 20,
                    CornerRadius = new CornerRadius(10),
                    Background = BrushOf(circleBg),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = new TextBlock
                    {
                        Text = done ? "✓" : (i + 1).ToString(CultureInfo.InvariantCulture),
                        FontSize = done ? 11.5 : 11,
                        FontWeight = FontWeights.Bold,
                        Foreground = BrushOf(circleFg),
                        HorizontalAlignment = HorizontalAlignment.Center,
                        VerticalAlignment = VerticalAlignment.Center
                    }
                };
                var stepLabel = new TextBlock
                {
                    Text = names[i],
                    FontSize = 12.2,
                    FontWeight = done || currentStep ? FontWeights.SemiBold : FontWeights.Normal,
                    Foreground = BrushOf(textColor),
                    VerticalAlignment = VerticalAlignment.Center,
                    TextWrapping = TextWrapping.NoWrap,
                    Margin = new Thickness(6, 0, 0, 0)
                };
                var pill = new Border
                {
                    Background = BrushOf(currentStep ? "#E8F6F2" : "Transparent"),
                    BorderBrush = BrushOf(currentStep ? "#B6DFD2" : "Transparent"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(7, 3, 9, 3),
                    Child = Row(circle, stepLabel)
                };
                Grid.SetColumn(pill, i * 2);
                grid.Children.Add(pill);

                if (i < 3)
                {
                    var line = new Border
                    {
                        Height = 2,
                        CornerRadius = new CornerRadius(1),
                        Background = BrushOf(i < activeStep ? "#0E6F5E" : "#DCE6E8"),
                        VerticalAlignment = VerticalAlignment.Center,
                        Margin = new Thickness(6, 0, 6, 0)
                    };
                    Grid.SetColumn(line, i * 2 + 1);
                    grid.Children.Add(line);
                }
            }

            stepperHost.Child = grid;
        }

        // ---- Segmented Auth Mode Switch (No ComboBox so ServiceUi ComboBox.Single() stays exact) ----
        var authBeginnerBtn = new Button
        {
            Content = "新手推荐：初始密码转密钥（用后即毁）",
            MinHeight = 32,
            Padding = new Thickness(12, 4, 12, 4),
            FontSize = 13,
            HorizontalContentAlignment = HorizontalAlignment.Center
        };
        AutomationProperties.SetName(authBeginnerBtn, "新手推荐：初始密码转密钥（用后即毁）");

        var authAdvancedBtn = new Button
        {
            Content = "进阶：已有 SSH 私钥",
            MinHeight = 32,
            Padding = new Thickness(12, 4, 12, 4),
            FontSize = 13,
            HorizontalContentAlignment = HorizontalAlignment.Center
        };
        AutomationProperties.SetName(authAdvancedBtn, "进阶：已有 SSH 私钥");

        var modeGrid = new Grid();
        modeGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.35, GridUnitType.Star) });
        modeGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(4) });
        modeGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        Grid.SetColumn(authBeginnerBtn, 0);
        Grid.SetColumn(authAdvancedBtn, 2);
        modeGrid.Children.Add(authBeginnerBtn);
        modeGrid.Children.Add(authAdvancedBtn);

        var modeSwitchCard = new Border
        {
            Background = BrushOf("#EFF5F6"),
            BorderBrush = BrushOf("#DCE6E8"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(9),
            Padding = new Thickness(3),
            Margin = new Thickness(0, 5, 0, 5),
            Child = modeGrid
        };

        void StyleModeSwitch()
        {
            bool beginner = authMode == 0;
            authBeginnerBtn.Background = BrushOf(beginner ? "#FFFFFF" : "#EFF5F6");
            authBeginnerBtn.BorderBrush = BrushOf(beginner ? "#BFDCD3" : "#EFF5F6");
            authBeginnerBtn.Foreground = BrushOf(beginner ? Green : Muted);
            authBeginnerBtn.FontWeight = beginner ? FontWeights.SemiBold : FontWeights.Normal;

            authAdvancedBtn.Background = BrushOf(!beginner ? "#FFFFFF" : "#EFF5F6");
            authAdvancedBtn.BorderBrush = BrushOf(!beginner ? "#BFDCD3" : "#EFF5F6");
            authAdvancedBtn.Foreground = BrushOf(!beginner ? Green : Muted);
            authAdvancedBtn.FontWeight = !beginner ? FontWeights.SemiBold : FontWeights.Normal;
        }

        // ---- Login Card Contents ----
        var hostField = Stack(Label("服务器 IPv4", 13, Muted, true), Gap(0, 5), hostBox);
        var sshPortField = Field("SSH 端口", sshPort);
        var userField = Field("SSH 用户", user);
        var sshRow = Pair(hostField, Pair(sshPortField, userField, 1.0, 12), 1.18, 14);

        var sshPortHint = Label("提示：Vultr / 阿里云 / 腾讯云多为 22；丽萨等请看云商面板自定义 SSH 端口（如 19255）。", 11.5, Muted);
        sshPortHint.Margin = new Thickness(0, 4, 0, 0);

        // Auto-detect managed credentials helper strip
        var managedCredHost = new Border
        {
            Background = BrushOf("#E8F6F1"),
            BorderBrush = BrushOf("#B8E1D3"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(10, 6, 10, 6),
            Margin = new Thickness(0, 6, 0, 0),
            Visibility = Visibility.Collapsed
        };

        // Beginner Mode PasswordBox panel (NEVER TextBox!)
        var pwdHeader = Apart(
            Label("云商一次性初始密码", 13, Muted, true),
            MiniBadge("仅内存单次使用 · 转密钥后立即销毁 · 绝不落盘", "#0E6F5E", "#E2F4EE"));
        var beginnerPanel = Stack(
            Gap(0, 6),
            pwdHeader,
            Gap(0, 5),
            pwdBox,
            lockPasswordCheck);

        // Advanced Mode key picker panel (kept in logical tree for automation)
        var auth = Pair(
            Field("SSH 私钥文件", Apart(identity, Row(Gap(8), FilePicker(identity, "选择用于登录的 SSH 私钥")))),
            Field("主机公钥记录  ·  known_hosts", Apart(known, Row(Gap(8), FilePicker(known, "选择已核验的主机记录")))));
        var bootstrapSummaryHost = new Border
        {
            Background = BrushOf("#E8F6F1"),
            BorderBrush = BrushOf("#B8E1D3"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(0, 5, 0, 0),
            Visibility = Visibility.Collapsed
        };
        var advancedPanel = Stack(Gap(0, 6), auth, bootstrapSummaryHost);

        var loginBadge = Badge("SSH · 内存转密钥");
        var loginHeader = Apart(Label("管理连接", 14.5, Ink, true), loginBadge);
        var login = PanelCard(Stack(loginHeader, modeSwitchCard, sshRow, sshPortHint, managedCredHost, beginnerPanel, advancedPanel), 14);
        login.Padding = new Thickness(16, 8, 16, 9);
        login.Margin = new Thickness(0, 0, 0, 7);

        // Compact 1-line summary bar shown when a running AnyTLS deployment is inspected/ready so Step 4 cards fit above the fold
        var compactTargetHost = new Border
        {
            Background = BrushOf("#FFFFFF"),
            BorderBrush = BrushOf(Light),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(11),
            Padding = new Thickness(14, 7, 14, 7),
            Margin = new Thickness(0, 0, 0, 7),
            Visibility = Visibility.Collapsed
        };

        // ---- Service Card Contents ----
        var portTitle = Label(initialProtocol == 3 ? "TCP 端口" : "UDP 端口", 13, Muted, true);
        AutomationProperties.SetName(port, initialProtocol == 3 ? "TCP 端口" : "UDP 端口");
        var portField = Stack(portTitle, Gap(0, 4), port);
        var protoRow = Pair(Field("协议", protocol), portField, 1.65);

        var advancedToggleBtn = new Button
        {
            Content = "▸ 展开高级选项：伪装域名 SNI / 遥测网卡（默认即可）",
            MinHeight = 24,
            Padding = new Thickness(4, 1, 6, 1),
            FontSize = 12,
            Foreground = BrushOf(Green),
            Background = Brushes.Transparent,
            BorderBrush = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(-4, 0, 0, 0)
        };
        AutomationProperties.SetName(advancedToggleBtn, "展开高级选项");

        var tlsInlineHint = Label("默认 REALITY 伪装 www.apple.com (:443) · 自动配置防火墙与 BBR 4MiB", 11.6, Muted);
        tlsInlineHint.HorizontalAlignment = HorizontalAlignment.Right;
        var tlsToolsRow = Apart(advancedToggleBtn, tlsInlineHint);
        tlsToolsRow.Margin = new Thickness(0, 4, 0, 0);

        Button DeploySniChip(string domain)
        {
            var chip = SmallBtn(domain, () =>
            {
                sni.Text = domain;
                sni.CaretIndex = sni.Text.Length;
                sni.Focus();
            });
            chip.MinHeight = 24;
            chip.Padding = new Thickness(8, 1, 8, 1);
            chip.FontSize = 11.4;
            return chip;
        }
        var sniQuickRow = Row(
            Label("伪装大站快捷选择：", 11.6, Muted),
            Gap(4),
            DeploySniChip("www.apple.com"),
            Gap(6),
            DeploySniChip("learn.microsoft.com"),
            Gap(6),
            DeploySniChip("www.icloud.com"));
        sniQuickRow.Margin = new Thickness(0, 5, 0, 0);

        var wanField = Stack(Label("遥测网卡（可选）", 13, Muted, true), Gap(0, 4), wanBox);
        var tlsExtraRow = Stack(Pair(Field("伪装域名 (SNI)", sni), wanField, 1.65), sniQuickRow);
        tlsExtraRow.Margin = new Thickness(0, 4, 0, 0);

        var inheritRulesCheck = new CheckBox
        {
            IsChecked = true,
            FontSize = 12.4,
            Foreground = BrushOf(Ink),
            VerticalContentAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 5, 0, 0),
            Visibility = Visibility.Collapsed
        };
        AutomationProperties.SetName(inheritRulesCheck, "部署后自动沿用当前节点分流规则");

        var hint = Label("", 11.8, Muted);
        hint.Margin = new Thickness(0, 3, 0, 0);

        var service = PanelCard(Stack(protoRow, tlsToolsRow, tlsExtraRow, inheritRulesCheck, hint), 14);
        service.Padding = new Thickness(16, 8, 16, 8);
        service.Margin = new Thickness(0, 0, 0, 7);

        // ---- Saved Servers 1-Click Switcher Strip (0.9.6) ----
        var savedTargetsHost = new Border
        {
            Background = BrushOf("#FFFFFF"),
            BorderBrush = BrushOf(Light),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(14, 8, 14, 6),
            Margin = new Thickness(0, 0, 0, 7),
            Visibility = Visibility.Collapsed
        };

        var liveSessionHost = new Border
        {
            CornerRadius = new CornerRadius(11),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(14, 7, 14, 7),
            Margin = new Thickness(0, 0, 0, 7),
            Visibility = Visibility.Collapsed
        };

        Body.Children.Add(stepperHost);
        Body.Children.Add(savedTargetsHost);
        Body.Children.Add(liveSessionHost);
        Body.Children.Add(compactTargetHost);
        Body.Children.Add(login);
        Body.Children.Add(service);
        Body.Children.Add(details);

        var progress = new Progress<string>(m => { if (page == 5 && busy) Say(m); });
        int activePageToken = pageToken;
        bool PageAlive() => !windowClosed && page == 5 && pageToken == activePageToken;

        void UpdateCheckedPlanStamp(string serverId, string stamp, int? activeMembers = null)
        {
            if (checkedPlan is not { } cur || cur.Remote.ID != serverId) return;
            checkedPlan = cur with
            {
                Remote = cur.Remote with
                {
                    Stamp = stamp,
                    ActiveMembers = activeMembers ?? cur.Remote.ActiveMembers
                }
            };
        }

        bool ConfirmSshHostFingerprint(SshHostFingerprint fp, string sshUser, bool willLockPwd)
        {
            bool accepted = false;
            var dlg = new Window
            {
                Title = "首次连接主机指纹核验 · 行舟 Connect",
                Owner = this,
                Width = 560,
                MinWidth = 500,
                SizeToContent = SizeToContent.Height,
                ResizeMode = ResizeMode.NoResize,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Background = BrushOf("#F5F8F9"),
                FontFamily = FontFamily,
                Icon = Icon
            };

            var header = Apart(
                Label("首次连接主机指纹核验（TOFU）", 16.5, Ink, true),
                Badge("发密码前必须确认", "#0E6F5E", "#E2F4EE"));

            var fpBox = new Border
            {
                Background = BrushOf("#F3F8F7"),
                BorderBrush = BrushOf("#CBE3DC"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(12, 9, 12, 9),
                Margin = new Thickness(0, 10, 0, 10),
                Child = Stack(
                    Label($"目标主机：{sshUser}@{fp.Host}:{fp.SshPort}    ·    密钥算法：{fp.KeyType}", 12.8, Ink, true),
                    Gap(0, 5),
                    new TextBlock
                    {
                        Text = fp.Sha256Fingerprint,
                        FontFamily = new FontFamily("Consolas, Cascadia Mono, Courier New"),
                        FontSize = 12.5,
                        FontWeight = FontWeights.SemiBold,
                        Foreground = BrushOf("#0E6F5E"),
                        TextWrapping = TextWrapping.Wrap
                    })
            };

            string lockNote = willLockPwd
                ? "随后在纯密钥登录验通后，将自动关闭 SSH 密码登录（并在重载后二次复核，绝不锁死服务器）。"
                : "随后将验证纯密钥免密登录并保留当前 SSH 密码登录设置。";
            var explain = Label(
                $"确认信任后，行舟会将此指纹固定写入本机私有 known_hosts，再通过一次性内存管道发送初始密码（绝不写盘），为本机生成并部署专属 Ed25519 密钥。{lockNote}",
                12.5, Muted);

            var card = PanelCard(Stack(header, fpBox, explain), 16, "#FFFFFF", 13);
            card.Margin = new Thickness(0, 0, 0, 12);

            var cancelBtn = Btn("取消", () => dlg.Close());
            cancelBtn.IsCancel = true;
            var confirmBtn = Btn("信任此指纹并继续", () =>
            {
                accepted = true;
                dlg.DialogResult = true;
                dlg.Close();
            }, primary: true);
            confirmBtn.IsDefault = true;

            var footRight = Row();
            AddActions(footRight, cancelBtn, confirmBtn);
            var footer = Apart(Label("新购主机核对 IP 与端口无误后点击继续即可。", 12, Muted), footRight);

            dlg.Content = new Border
            {
                Padding = new Thickness(18),
                Child = Stack(card, footer)
            };
            return dlg.ShowDialog() == true && accepted;
        }

        async Task RunPreDeployProbeAsync(DeployTarget target)
        {
            if (preview || target.Mode != "tls") return;
            int gen = ++preProbeGen;
            preProbeLoading = true;
            preProbeResult = null;
            if (PageAlive()) Refresh();
            try
            {
                var res = await Task.Run(() => PortReachabilityProbe.ProbePreDeployAsync(target.Host, target.Port));
                if (!PageAlive() || gen != preProbeGen || checkedPlan?.Target != target) return;
                preProbeResult = res;
            }
            catch
            {
                if (!PageAlive() || gen != preProbeGen) return;
                preProbeResult = null;
            }
            finally
            {
                if (PageAlive() && gen == preProbeGen)
                {
                    preProbeLoading = false;
                    Refresh();
                }
            }
        }

        async Task RunPostDeployTlsProbeAsync(DeployTarget target, ServerState state, bool userInitiated)
        {
            if (preview || target.Mode != "tls" || !state.Running || state.CanClaim) return;
            int gen = ++postProbeGen;
            postProbeLoading = true;
            postProbeResult = null;
            if (PageAlive()) Refresh();
            if (userInitiated)
            {
                Say(state.IsReality
                    ? $"正在经本机物理网卡直连校验 {target.Host}:{target.Port} 的 REALITY 真实大站伪装回落…"
                    : $"正在经本机物理网卡直连校验 {target.Host}:{target.Port} 的 TLS 握手与证书指纹…");
            }
            try
            {
                string effectiveSni = string.IsNullOrWhiteSpace(state.SNI) ? target.EffectiveSni : state.SNI;
                var res = await Task.Run(() => state.IsReality
                    ? PortReachabilityProbe.ProbeRealityDecoyAsync(target.Host, target.Port, effectiveSni)
                    : PortReachabilityProbe.ProbePostDeployTlsAsync(target.Host, target.Port, effectiveSni, state.CertSHA256));
                if (!PageAlive() || gen != postProbeGen || checkedPlan?.Remote.ID != state.ID) return;
                postProbeResult = res;
                if (userInitiated)
                    Say(res.Summary, res.Status != PortProbeStatus.TlsMatched);
            }
            catch (Exception ex)
            {
                if (!PageAlive() || gen != postProbeGen) return;
                postProbeResult = new PortProbeResult(
                    PortProbeStatus.Error, target.Host, target.Port, -1, -1, false, "", false,
                    "端口直连校验异常", Message(ex));
                if (userInitiated)
                    Say("端口直连校验异常：" + Message(ex), true);
            }
            finally
            {
                if (PageAlive() && gen == postProbeGen)
                {
                    postProbeLoading = false;
                    Refresh();
                }
            }
        }

        async Task LoadMembersAsync(DeploymentPlan plan, bool userInitiated)
        {
            if (preview || !plan.Remote.SupportsMembers || !plan.Remote.Running || plan.Remote.CanClaim) return;
            int gen = ++memberRequestGen;
            memberLoading = true;
            memberError = null;
            memberListServerId = plan.Remote.ID;
            if (PageAlive()) Refresh();
            try
            {
                var result = await Task.Run(() => manager.ListTlsMembers(plan));
                if (!PageAlive() || gen != memberRequestGen || checkedPlan?.Remote.ID != plan.Remote.ID) return;
                memberList = result;
                memberListServerId = plan.Remote.ID;
                memberError = null;
                int nonOwnerActive = result.Members.Count(m => m.IsActive && !m.IsOwner);
                UpdateCheckedPlanStamp(plan.Remote.ID, result.Stamp, nonOwnerActive);
                if (userInitiated)
                    Say($"已刷新成员列表（当前活跃成员 {nonOwnerActive} / {result.MaxMembers}）。");
            }
            catch (Exception ex)
            {
                if (!PageAlive() || gen != memberRequestGen || checkedPlan?.Remote.ID != plan.Remote.ID) return;
                memberError = Message(ex);
                if (userInitiated)
                    Say("读取成员列表失败：" + memberError, true);
            }
            finally
            {
                if (PageAlive() && gen == memberRequestGen)
                {
                    memberLoading = false;
                    Refresh();
                }
            }
        }

        async Task<string?> ImportTlsJsonIntoVaultAsync(string jsonText)
        {
            var imported = Import.TlsNodesJson(jsonText);
            Node? policyDonor = GetPolicyDonor();
            var usedNames = new HashSet<string>(nodes.Values.Select(n => n.Name), StringComparer.OrdinalIgnoreCase);
            var prepared = new (Guid Id, Node Node)[imported.Nodes.Length];
            for (int i = 0; i < imported.Nodes.Length; i++)
            {
                var unique = imported.Nodes[i] with { Name = UniqueNodeName(imported.Nodes[i].Name, usedNames) };
                if (policyDonor != null)
                    unique = unique.WithPolicyFrom(policyDonor);
                else
                    (unique, _, _) = RulePresets.ApplyStarter(unique);
                Validation.Check(unique);
                prepared[i] = (Guid.NewGuid(), unique);
            }
            await Task.Run(async () =>
            {
                parts.Prepare("tls");
                foreach (var (_, n) in prepared)
                    await engine.Check(n);
                foreach (var (id, n) in prepared)
                    storage.Save(id, n);
            });
            foreach (var (id, n) in prepared)
                nodes[id] = n;
            var active = prepared[imported.ActiveIndex];
            if (session == null)
            {
                current = active.Id;
                FootName.Text = active.Node.Name;
            }
            string policyNote = policyDonor != null ? "已沿用当前节点的分流规则" : "已附带常用分流预设";
            string liveSuffix = session != null ? "，当前连接未中断" : "";
            string msg = $"已直接加密导入本机节点「{active.Node.Name}」（{policyNote}，全程未落盘明文{liveSuffix}）。";
            Say(msg);
            return msg;
        }

        bool syncing = false;

        async Task EnsureDisconnectedIfActiveHostAsync(string targetHost, string actionLabel)
        {
            if (!IsTargetActiveServer(targetHost)) return;
            bool stopped = await StopSessionAndWaitAsync($"正在先安全断开当前连接，以便对活跃服务器执行「{actionLabel}」…");
            if (!stopped)
                throw new InputError("当前连接仍在断开中，请稍候手动断开后再重试。");
        }

        async Task InspectCore()
        {
            if (preview) return;
            checkedPlan = null;
            ResetMembers();
            ResetProbes();
            Refresh();
            Remember();
            var target = ReadTarget();
            checkedPlan = await Task.Run(() => manager.Inspect(target, progress));
            SaveTargetToStore(target, checkedPlan);
            Refresh();
            if (checkedPlan is { Target.Mode: "tls", CanInstall: true } readyToInstall)
                _ = RunPreDeployProbeAsync(readyToInstall.Target);
        }

        async Task BootstrapAndInspect()
        {
            if (preview) return;
            string hostText = host.Text.Trim();
            if (!Validation.IsV4(hostText) || hostText is "1.1.1.1" or "10.99.0.2")
                throw new InputError("请填写云商面板显示的公网 IPv4 地址。");
            int parsedSshPort = Validation.Number(sshPort.Text, 1, 65535, "SSH 端口");
            string userText = user.Text.Trim();
            if (string.IsNullOrEmpty(userText))
                throw new InputError("请填写 SSH 登录用户名（通常为 root）。");

            byte[] pwdBytes = ReadPasswordUtf8(initialPwd);
            bool lockPwd = lockPasswordCheck.IsChecked == true;
            try
            {
                if (pwdBytes.Length == 0)
                    throw new InputError("请填写云商提供的一次性初始密码，或切换到「进阶：已有 SSH 私钥」。");

                // Validate service port early so user doesn't bootstrap with a bad port field.
                if (protocol.SelectedIndex == 3)
                {
                    int p = Validation.Number(port.Text, 1, 65535, "TCP 端口");
                    if (p == 22) throw new InputError("TCP 端口不能使用 22（保留给 SSH）。");
                }
                else if (protocol.SelectedIndex is 0 or 1)
                {
                    _ = Validation.Number(port.Text, 1024, 65535, "UDP 端口");
                }

                Say($"正在连接 {hostText}:{parsedSshPort} 获取 SSH 主机公钥指纹…");
                var trustedHost = await Task.Run(() => SshBootstrap.FetchHostFingerprintAsync(hostText, parsedSshPort));

                if (!ConfirmSshHostFingerprint(trustedHost, userText, lockPwd))
                {
                    Say("已取消指纹确认，初始密码已从内存立即销毁，未发送任何凭据。");
                    return;
                }

                Say("正在通过一次性内存管道生成专属 Ed25519 密钥并写入服务器…");
                var result = await Task.Run(() => SshBootstrap.BootstrapWithPasswordAsync(
                    storage, hostText, parsedSshPort, userText, trustedHost, pwdBytes, lockPwd, progress));

                initialPwd.Clear();
                syncing = true;
                try
                {
                    identity.Text = result.IdentityPath;
                    known.Text = result.KnownHostsPath;
                    authMode = 1;
                }
                finally { syncing = false; }

                Remember();
                lastBootstrapResult = result;
                lastBootstrapHost = hostText;
                lastBootstrapSshPort = parsedSshPort;
                if (result.PasswordAuthLocked)
                {
                    lastSshPasswordLocked = true;
                    lastSshLockedHost = hostText;
                    lastSshLockedPort = parsedSshPort;
                }
                try { SaveTargetToStore(ReadTarget()); } catch { }
                Refresh();

                Say("专属 Ed25519 密钥已验通，正在检查服务器状态…");
                await InspectCore();
            }
            finally
            {
                initialPwd.Clear();
                CryptographicOperations.ZeroMemory(pwdBytes);
            }
        }

        async Task LockSshPasswordFlow(DeploymentPlan plan)
        {
            if (preview) return;
            if (plan.Target != ReadTarget()) throw new InputError("输入发生变化，请重新检查服务器。");
            var answer = MessageBox.Show(
                this,
                $"{plan.Name}   ·   {plan.Target.Host}:{plan.Target.SshPort}\n\n" +
                "行舟会先验证当前 SSH 私钥能否免密登录，验证通过后才写入 /etc/ssh/sshd_config.d/00-xingzhou-pubkey.conf 关闭密码登录，" +
                "并在重载 sshd 后二次复核纯密钥登录（若复核失败将自动回滚，绝不锁死服务器）。\n\n确认锁死为仅密钥登录吗？",
                "锁死 SSH 仅密钥登录",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question,
                MessageBoxResult.No);
            if (answer != MessageBoxResult.Yes) return;

            await During(async () =>
            {
                Say("正在复核纯密钥登录并关闭 SSH 密码登录…");
                await Task.Run(() => SshBootstrap.LockSshPasswordAuthAsync(plan.Target, progress));
                lastSshPasswordLocked = true;
                lastSshLockedHost = plan.Target.Host;
                lastSshLockedPort = plan.Target.SshPort;
                Refresh();
                Say("已安全关闭服务器 SSH 密码登录，并完成重载后二次纯密钥登录复核。");
            });
        }

        async Task Apply(string operation, string text)
        {
            if (preview || checkedPlan == null) return;
            var before = checkedPlan;
            if (before.Target != ReadTarget()) throw new InputError("输入发生变化，请重新检查。");
            bool isTls = before.Target.Mode == "tls";
            bool affectsActive = IsTargetActiveServer(before.Target.Host);
            string warning = operation switch
            {
                "uninstall" => isTls
                    ? "仅停止并删除这台服务器的 AnyTLS 服务（xingzhou-tls.service）、证书/PSK、成员凭据与托管版本，绝不改动 SSH (22) 或 WireGuard / AmneziaWG 网关。本机节点会保留，无法继续使用原凭据连接。"
                    : "将停止并删除这台服务器的行舟服务、配对密钥、所有托管版本和自启链接。本机节点会保留，无法继续使用原密钥连接。",
                "rollback" => isTls
                    ? $"将恢复 AnyTLS 服务版本 {(before.Remote.Recoverable ? before.Remote.Version : before.Remote.Previous)} 并重启 xingzhou-tls.service，原有证书与 PSK 保持不变。"
                    : $"将恢复版本 {(before.Remote.Recoverable ? before.Remote.Version : before.Remote.Previous)} 并重启行舟服务，保留现有配对。",
                "upgrade" => isTls
                    ? $"当前 {before.Remote.Version}  →  客户端内置 {bundle}  ({before.ImageHash[..12]})\n\n将保留当前程序供回滚，替换更早的备份并重启 AnyTLS 服务。现有凭据与主 PSK 完整保留，客户端无需重新配置。请确认版本方向。"
                    : $"当前 {before.Remote.Version}  →  客户端内置 {bundle}  ({before.ImageHash[..12]})\n\n将保留当前程序供回滚，替换更早的备份并重启服务。请确认版本方向。",
                "enable-reality" =>
                    $"当前 传统证书钉扎（SNI: {before.Remote.SNI}）  →  REALITY 防阻断伪装（伪装目标: {(Validation.IsPublicRealitySni(before.Target.EffectiveSni) ? before.Target.EffectiveSni : DeployTarget.DefaultTlsSni)}）\n\n" +
                    $"将自动原地升级至 xz-server {bundle}（如需），生成 X25519 REALITY 密钥对与 ShortID，彻底消除自签证书与 .internal 域名特征并开启首包分片随机填充；本机节点将同步原地加密更新（完整保留主密钥、合租成员与全部分流规则）。\n" +
                    "提示：若曾签发副机/好友凭据，升级后让对方点一次「刷新订阅」或重新发一行分享码即可。确认立即升级吗？",
                "restart" => isTls
                    ? "将重启 AnyTLS 服务（xingzhou-tls.service），使用该节点的连接会暂时中断。"
                    : "将重启行舟服务，使用该节点的连接会暂时中断。",
                _ => ""
            };
            if (affectsActive)
            {
                string activeNote = "注意：此服务器正承载当前活跃连接，确认后将先自动安全断开本机连接，再执行该操作。";
                warning = string.IsNullOrEmpty(warning) ? activeNote : warning + "\n\n" + activeNote;
            }
            if (warning != "" && MessageBox.Show(this, $"{before.Name}   ·   {before.Target.Host}:{before.Target.Port}\n\n{warning}", text,
                MessageBoxButton.YesNo, operation == "uninstall" ? MessageBoxImage.Warning : MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;

            if (affectsActive)
                await EnsureDisconnectedIfActiveHostAsync(before.Target.Host, text);

            Node? donor = operation is "install" or "collect" && inheritRulesCheck.IsChecked == true ? GetPolicyDonor() : null;
            checkedPlan = null;
            ResetMembers();
            ResetProbes();
            ServerState state;
            try { state = await Task.Run(() => manager.Apply(before, operation, progress, CancellationToken.None, donor)); }
            catch { Refresh(); throw; }
            if (state.State == "absent")
            {
                Refresh();
                Say(isTls
                    ? "已移除 AnyTLS 服务（xingzhou-tls.service）、开机启动及服务端凭据，未改动 SSH 或其他服务。原本机节点仍保留。"
                    : "已移除服务、开机启动及服务器配对文件。原本机节点仍保留。");
                return;
            }
            if (operation == "enable-reality" && !string.IsNullOrWhiteSpace(state.SNI))
            {
                syncing = true;
                try { sni.Text = state.SNI; }
                finally { syncing = false; }
                Remember();
            }
            var updatedTarget = operation == "enable-reality" ? ReadTarget() : before.Target;
            checkedPlan = before with { Target = updatedTarget, Remote = state };
            if (operation is "install" or "collect" or "enable-reality")
            {
                var id = Guid.ParseExact(state.ID, "N");
                var loadedNode = storage.Load(id);
                nodes[id] = loadedNode;
                if (operation == "enable-reality")
                {
                    foreach (var dup in nodes.Where(kv =>
                        kv.Key != id &&
                        kv.Value.Protocol == Protocol.AnyTls &&
                        string.Equals(kv.Value.Host, loadedNode.Host, StringComparison.OrdinalIgnoreCase) &&
                        kv.Value.Port == loadedNode.Port &&
                        string.Equals(kv.Value.TlsPskHex, loadedNode.TlsPskHex, StringComparison.OrdinalIgnoreCase)).ToArray())
                    {
                        var syncedDup = dup.Value with
                        {
                            TlsSni = loadedNode.TlsSni,
                            TlsCertSha256 = "",
                            TlsRealityPublicKey = loadedNode.TlsRealityPublicKey,
                            TlsRealityShortId = loadedNode.TlsRealityShortId
                        };
                        storage.Save(dup.Key, syncedDup);
                        nodes[dup.Key] = syncedDup;
                    }
                }
                if (session == null && (operation != "enable-reality" || current == id || current == Guid.Empty))
                {
                    current = id;
                    FootName.Text = nodes[id].Name;
                }
            }
            if (operation is "install" or "collect" or "upgrade" or "enable-reality")
                SaveTargetToStore(updatedTarget, checkedPlan);
            Refresh();
            if (operation == "enable-reality")
            {
                Say($"已原地升级为 REALITY 防阻断伪装（SNI: {state.SNI}），本机加密节点与分流规则已自动同步，正在校验物理直连 {updatedTarget.Port} 端口…");
                if (state.Running && !state.CanClaim)
                    _ = RunPostDeployTlsProbeAsync(updatedTarget, state, userInitiated: false);
            }
            else if (operation is "install" or "collect")
            {
                string ruleNote = donor != null ? "已沿用原有节点分流规则" : "已附带常用分流预设";
                string liveTail = session != null ? "（当前主连接未中断；校验通过后可一键设为副出口或切换为主节点）" : "";
                Say(isTls
                    ? $"AnyTLS (REALITY) 服务端已部署，凭据已直接加密入库（{ruleNote}），正在执行本机物理直连 {before.Target.Port} 端口校验…{liveTail}"
                    : $"已加密保存节点（{ruleNote}），服务器导出已移除。{liveTail}");
                if (isTls && state.Running && !state.CanClaim)
                    _ = RunPostDeployTlsProbeAsync(before.Target, state, userInitiated: false);
            }
            else
            {
                Say(isTls
                    ? "AnyTLS 服务状态与运行版本已核对，现有凭据与主 PSK 保持不变。"
                    : "服务状态与运行版本已核对，原有配对保持不变。");
            }
        }

        async Task RedeployOn8443Async(DeploymentPlan currentPlan)
        {
            if (preview) return;
            if (currentPlan.Target != ReadTarget()) throw new InputError("输入发生变化，请重新检查服务器。");
            bool affectsActive = IsTargetActiveServer(currentPlan.Target.Host);
            string activeLine = affectsActive ? "\n\n注意：此服务器正承载当前活跃连接，确认后将先自动安全断开本机连接。" : "";
            var confirm = MessageBox.Show(
                this,
                $"{currentPlan.Name}   ·   当前端口 TCP {currentPlan.Target.Port} → 改用 TCP 8443\n\n" +
                "将自动依次执行：\n" +
                $"1. 干净卸载 TCP {currentPlan.Target.Port} 上的 AnyTLS 服务（不改动 SSH 或其他服务）\n" +
                "2. 将端口切换为 TCP 8443 并重新预检服务器\n" +
                "3. 重新部署 AnyTLS 服务（自动放行 ufw/firewalld 8443 端口与 BBR 优化）并加密入库\n" +
                $"4. 自动复测本机物理直连 8443 端口的 TLS 握手与证书指纹{activeLine}\n\n确认执行吗？",
                "改用 8443 端口重部署",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question,
                MessageBoxResult.No);
            if (confirm != MessageBoxResult.Yes) return;

            if (affectsActive)
                await EnsureDisconnectedIfActiveHostAsync(currentPlan.Target.Host, "改用 8443 重部署");

            Node? donor = inheritRulesCheck.IsChecked == true ? GetPolicyDonor() : null;
            checkedPlan = null;
            ResetMembers();
            ResetProbes();
            Refresh();

            Say($"正在卸载 TCP {currentPlan.Target.Port} 上的旧 AnyTLS 服务…");
            var removed = await Task.Run(() => manager.Apply(currentPlan, "uninstall", progress));
            if (removed.State != "absent")
                throw new InputError("原端口卸载未确认，已停止切换端口，请刷新检查服务器。");

            syncing = true;
            try { port.Text = "8443"; }
            finally { syncing = false; }
            Remember();

            var newTarget = ReadTarget();
            Say("正在检查 TCP 8443 端口与主机环境…");
            var newPlan = await Task.Run(() => manager.Inspect(newTarget, progress));
            if (!newPlan.CanInstall)
            {
                checkedPlan = newPlan;
                Refresh();
                throw new InputError("TCP 8443 端口未处于可安装状态，请核对服务器当前状态。");
            }

            Say("正在于 TCP 8443 重新部署 AnyTLS 服务并加密入库…");
            var installed = await Task.Run(() => manager.Apply(newPlan, "install", progress, CancellationToken.None, donor));
            var newId = Guid.ParseExact(installed.ID, "N");
            nodes[newId] = storage.Load(newId);
            if (session == null)
            {
                current = newId;
                FootName.Text = nodes[newId].Name;
            }
            checkedPlan = newPlan with { Remote = installed };
            SaveTargetToStore(newTarget, checkedPlan);
            Refresh();

            Say("TCP 8443 部署完成，正在执行本机物理直连 TLS 校验…");
            await RunPostDeployTlsProbeAsync(newTarget, installed, userInitiated: true);
        }

        async Task IssueMemberFlow()
        {
            if (preview || checkedPlan is not { Target.Mode: "tls", Remote: { Running: true, CanClaim: false, SupportsMembers: true } } plan) return;
            if (plan.Target != ReadTarget()) throw new InputError("输入发生变化，请重新检查服务器。");
            int maxMembers = memberList is { MaxMembers: > 0 } ? memberList.MaxMembers : (plan.Remote.MaxMembers > 0 ? plan.Remote.MaxMembers : Deployment.MaxTlsMembers);
            int activeCount = memberList != null
                ? memberList.Members.Count(m => m.IsActive && !m.IsOwner)
                : plan.Remote.ActiveMembers;
            if (activeCount >= maxMembers)
                throw new InputError($"已达到活跃成员上限（{maxMembers}），请先吊销不再使用的成员凭据。");

            string? label = MemberDialogs.OpenIssueMemberDialog(this, activeCount, maxMembers);
            if (label == null) return;

            IssuedTlsMemberResult? issued = null;
            await During(async () =>
            {
                Say($"正在为「{label}」签发独立 32B PSK 凭据…");
                issued = await Task.Run(() => manager.IssueTlsMember(plan, label));
                var updatedPlan = plan with
                {
                    Remote = plan.Remote with
                    {
                        Stamp = issued.Stamp,
                        ActiveMembers = activeCount + 1
                    }
                };
                checkedPlan = updatedPlan;
                try
                {
                    int gen = ++memberRequestGen;
                    var fresh = await Task.Run(() => manager.ListTlsMembers(updatedPlan));
                    if (gen == memberRequestGen && checkedPlan?.Remote.ID == updatedPlan.Remote.ID)
                    {
                        memberList = fresh;
                        memberListServerId = updatedPlan.Remote.ID;
                        memberError = null;
                        UpdateCheckedPlanStamp(updatedPlan.Remote.ID, fresh.Stamp, fresh.Members.Count(m => m.IsActive && !m.IsOwner));
                    }
                }
                catch
                {
                    if (memberList != null)
                        memberList = memberList with { Stamp = issued.Stamp, Members = [.. memberList.Members, issued.Member] };
                }
                Refresh();
                Say(issued.HotReloaded
                    ? $"已为「{issued.Member.Label}」签发独立凭据（热加载生效 · 在线连接未中断）。"
                    : $"已为「{issued.Member.Label}」签发独立凭据（服务端已重启生效）。");
            });

            if (issued != null && PageAlive())
            {
                MemberDialogs.OpenMemberHandoverDialogAsync(
                    this,
                    issued,
                    plan.Target.Host,
                    plan.Target.Port,
                    ImportTlsJsonIntoVaultAsync);
            }
        }

        async Task RotateMemberSubFlow(TlsMemberRecord member)
        {
            if (preview || checkedPlan is not { Target.Mode: "tls", Remote: { Running: true, CanClaim: false, SupportsMembers: true } } plan) return;
            if (!Deployment.SupportsTlsSubscriptions(plan.Remote))
                throw new InputError($"当前服务端不支持托管专属订阅，请先原地升级至 {bundle}。");
            if (plan.Target != ReadTarget()) throw new InputError("输入发生变化，请重新检查服务器。");

            RotatedTlsMemberSubResult? rotated = null;
            await During(async () =>
            {
                Say(member.HasSubscription
                    ? $"正在为「{member.Label}」零中断轮换专属订阅令牌…"
                    : $"正在为「{member.Label}」生成复用 :443 的专属订阅链接…");
                rotated = await Task.Run(() => manager.RotateTlsMemberSub(plan, member.Id));
                var updatedPlan = plan with { Remote = plan.Remote with { Stamp = rotated.Stamp } };
                checkedPlan = updatedPlan;
                try
                {
                    int gen = ++memberRequestGen;
                    var fresh = await Task.Run(() => manager.ListTlsMembers(updatedPlan));
                    if (gen == memberRequestGen && checkedPlan?.Remote.ID == updatedPlan.Remote.ID)
                    {
                        memberList = fresh;
                        memberListServerId = updatedPlan.Remote.ID;
                        memberError = null;
                        UpdateCheckedPlanStamp(updatedPlan.Remote.ID, fresh.Stamp, fresh.Members.Count(m => m.IsActive && !m.IsOwner));
                    }
                }
                catch
                {
                    if (memberList != null)
                    {
                        memberList = memberList with
                        {
                            Stamp = rotated.Stamp,
                            Members = memberList.Members.Select(m => m.Id == member.Id ? rotated.Member : m).ToArray()
                        };
                    }
                }
                Refresh();
                Say(rotated.HotReloaded
                    ? $"已为「{member.Label}」更新专属订阅链接（热加载生效 · 隧道未中断）。"
                    : $"已为「{member.Label}」更新专属订阅链接（服务端已重启生效）。");
            });

            if (rotated != null && PageAlive())
            {
                MemberDialogs.OpenRotatedSubDialog(this, rotated, plan.Target.Host, plan.Target.Port);
            }
        }

        async Task RevokeMemberFlow(TlsMemberRecord member)
        {
            if (preview || checkedPlan is not { Target.Mode: "tls", Remote: { Running: true, CanClaim: false, SupportsMembers: true } } plan) return;
            if (plan.Target != ReadTarget()) throw new InputError("输入发生变化，请重新检查服务器。");
            if (!MemberDialogs.ConfirmRevokeMember(this, member, plan.Name)) return;

            await During(async () =>
            {
                Say($"正在吊销「{member.Label}」并切断活跃连接…");
                var revoked = await Task.Run(() => manager.RevokeTlsMember(plan, member.Id));
                int nextActive = Math.Max(0, (memberList != null ? memberList.Members.Count(m => m.IsActive && !m.IsOwner) : plan.Remote.ActiveMembers) - 1);
                var updatedPlan = plan with
                {
                    Remote = plan.Remote with
                    {
                        Stamp = revoked.Stamp,
                        ActiveMembers = nextActive
                    }
                };
                checkedPlan = updatedPlan;
                try
                {
                    int gen = ++memberRequestGen;
                    var fresh = await Task.Run(() => manager.ListTlsMembers(updatedPlan));
                    if (gen == memberRequestGen && checkedPlan?.Remote.ID == updatedPlan.Remote.ID)
                    {
                        memberList = fresh;
                        memberListServerId = updatedPlan.Remote.ID;
                        memberError = null;
                        UpdateCheckedPlanStamp(updatedPlan.Remote.ID, fresh.Stamp, fresh.Members.Count(m => m.IsActive && !m.IsOwner));
                    }
                }
                catch
                {
                    if (memberList != null)
                    {
                        var nowUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
                        memberList = memberList with
                        {
                            Stamp = revoked.Stamp,
                            Members = memberList.Members.Select(m => m.Id == member.Id
                                ? m with { Status = "revoked", RevokedUtc = nowUtc, ActiveSessions = 0 }
                                : m).ToArray()
                        };
                    }
                }
                Refresh();
                string subHint = member.HasSubscription ? "，其专属订阅已同步失效" : "";
                Say($"已吊销「{member.Label}」，立即断开 {revoked.DroppedConnections} 条活跃连接{subHint}（其他成员零中断）。");
            });
        }

        async Task PruneMemberFlow(TlsMemberRecord member)
        {
            if (preview || checkedPlan is not { Target.Mode: "tls", Remote: { Running: true, CanClaim: false, SupportsMembers: true } } plan) return;
            if (plan.Target != ReadTarget()) throw new InputError("输入发生变化，请重新检查服务器。");

            await During(async () =>
            {
                Say($"正在清理「{member.Label}」的历史记录…");
                var pruned = await Task.Run(() => manager.PruneTlsMember(plan, member.Id));
                var updatedPlan = plan with { Remote = plan.Remote with { Stamp = pruned.Stamp } };
                checkedPlan = updatedPlan;
                try
                {
                    int gen = ++memberRequestGen;
                    var fresh = await Task.Run(() => manager.ListTlsMembers(updatedPlan));
                    if (gen == memberRequestGen && checkedPlan?.Remote.ID == updatedPlan.Remote.ID)
                    {
                        memberList = fresh;
                        memberListServerId = updatedPlan.Remote.ID;
                        memberError = null;
                        UpdateCheckedPlanStamp(updatedPlan.Remote.ID, fresh.Stamp, fresh.Members.Count(m => m.IsActive && !m.IsOwner));
                    }
                }
                catch
                {
                    if (memberList != null)
                    {
                        memberList = memberList with
                        {
                            Stamp = pruned.Stamp,
                            Members = memberList.Members.Where(m => m.Id != member.Id).ToArray()
                        };
                    }
                }
                Refresh();
                Say($"已清理已吊销成员「{member.Label}」的历史记录。");
            });
        }

        async Task TestLan()
        {
            if (preview || checkedPlan == null) return;
            if (session != null)
            {
                Say("局域网通道自测需要独占本地测试通道；请先断开当前连接后再执行。", true);
                return;
            }
            var plan = checkedPlan;
            if (plan.Target != ReadTarget()) throw new InputError("请重新检查服务器。");
            Say("正在通过局域网节点测试 TCP、UDP 和出口…");
            string[] lines = await Task.Run(() => manager.TestLan(plan));
            int count = lines.Skip(2).Take(2).Count(line => line.EndsWith(" VERIFIED", StringComparison.Ordinal));
            var outcome = count > 0 ? $"DNS 与 TLS 通过 {count}/2" : lines[4] == "EGRESS DNS_FAILED" ? "未取得公网 DNS 应答" : "公网 TLS 未通过";
            Say($"TCP 4/4    UDP 4/4    {outcome}", count == 0);
        }

        void CopyManualCommand() => Try(() =>
        {
            if (protocol.SelectedIndex == 2)
            {
                Clipboard.SetText("cat /etc/ssh/ssh_host_ed25519_key.pub");
                Say("已复制主机公钥查看命令。");
                return;
            }
            if (protocol.SelectedIndex == 3)
            {
                string sampleHost = Validation.IsV4(host.Text.Trim()) ? host.Text.Trim() : "192.0.2.45";
                string samplePort = int.TryParse(port.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPort)
                    && parsedPort is >= 1 and <= 65535 && parsedPort != 22
                    ? parsedPort.ToString(CultureInfo.InvariantCulture)
                    : "443";
                string sampleSni = string.IsNullOrWhiteSpace(sni.Text) ? DeployTarget.DefaultTlsSni : sni.Text.Trim();
                string sampleWan = wanDev.Text.Trim();
                string cmd = $"sudo ./xz-server install-tls --host {sampleHost} --port {samplePort} --sni {sampleSni}"
                    + (sampleWan == "" ? "" : $" --wan-dev {sampleWan}");
                Clipboard.SetText(cmd);
                Say("已复制 AnyTLS 手动部署命令，请在已上传并核对 xz-server 的 Linux 目录运行。");
                return;
            }
            var t = ReadTarget();
            if (!Validation.IsV4(t.Host)) throw new InputError("请输入服务器 IPv4。");
            var nic = t.Source();
            Clipboard.SetText($"sudo ./xz-server plan --mode {t.Mode} --host {t.Host} --port {t.Port}" + (nic == null ? "" : " --lan-source " + nic.Source));
            Say("请在已上传并核对 xz-server 的 Linux 目录运行。");
        });

        UIElement? BuildPreProbeBanner(DeployTarget target)
        {
            if (preProbeLoading)
            {
                return new Border
                {
                    Background = BrushOf("#F2F7F8"),
                    BorderBrush = BrushOf("#D8E3E6"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(8),
                    Margin = new Thickness(0, 4, 0, 0),
                    Padding = new Thickness(10, 4, 10, 4),
                    Child = Label($"正在经本机物理网卡直连探测 {target.Host}:{target.Port} 端口连通性…", 12, Muted)
                };
            }
            if (preProbeResult is not { } res) return null;

            string bg, border, fg, text;
            switch (res.Status)
            {
                case PortProbeStatus.PortClosedRefused:
                    bg = "#E8F6F1";
                    border = "#B8E1D3";
                    fg = "#0E6F5E";
                    text = $"✓ 本机物理直连 {res.Port} 端口畅通（部署后可直接连接 · {res.TcpMs} ms）";
                    break;
                case PortProbeStatus.TimeoutBlocked:
                    bg = "#FFF8EC";
                    border = "#F0D6A8";
                    fg = "#8F5700";
                    text = $"⚠ 本机直连 {res.Port} 端口超时（可能是服务器防火墙/安全组拦截，或国内单端口阻断；部署时会自动放行系统防火墙并在部署后复测）";
                    break;
                case PortProbeStatus.TcpOpenOnly:
                    bg = "#F2F7F8";
                    border = "#CFDCE0";
                    fg = "#445F68";
                    text = $"ℹ 本机直连 {res.Port} 端口当前已有服务响应（TCP {res.TcpMs} ms），请确认该端口未被其他程序占用。";
                    break;
                default:
                    bg = "#F5F8F9";
                    border = "#DCE6E8";
                    fg = Muted;
                    text = $"ℹ 预探测提示：{res.Summary}";
                    break;
            }

            return new Border
            {
                Background = BrushOf(bg),
                BorderBrush = BrushOf(border),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(10, 4, 10, 4),
                Margin = new Thickness(0, 4, 0, 0),
                Child = Label(text, 12, fg, res.Status is PortProbeStatus.PortClosedRefused or PortProbeStatus.TimeoutBlocked)
            };
        }

        UIElement? BuildPostProbeCard(DeploymentPlan plan, bool hasLocal, Guid localId)
        {
            if (!postProbeLoading && postProbeResult == null) return null;
            bool realityMode = plan.Remote.IsReality;
            string cardTitle = realityMode ? "端口直连与 REALITY 伪装校验" : "端口直连与指纹校验";
            string effectiveSni = string.IsNullOrWhiteSpace(plan.Remote.SNI) ? plan.Target.EffectiveSni : plan.Remote.SNI;

            if (postProbeLoading)
            {
                string loadingText = realityMode
                    ? $"正在经本机物理网卡直连校验 {plan.Target.Host}:{plan.Target.Port} 的 REALITY 真实大站伪装回落（{effectiveSni}）…"
                    : $"正在经本机物理网卡直连校验 {plan.Target.Host}:{plan.Target.Port} 的 TLS 握手与服务端证书指纹…";
                var loadingCard = PanelCard(
                    Apart(
                        Stack(
                            Row(Label(cardTitle, 14.5, Ink, true), Gap(8), Badge("检测中…", Muted, "#EFF4F6")),
                            Gap(0, 4),
                            Label(loadingText, 12.5, Muted)),
                        Gap(0)),
                    14, "#F7FBFA", 13);
                loadingCard.BorderBrush = BrushOf("#D2E6E1");
                loadingCard.Padding = new Thickness(16, 9, 16, 9);
                loadingCard.Margin = new Thickness(0, 8, 0, 0);
                return loadingCard;
            }

            var res = postProbeResult!;

            if (res.Status == PortProbeStatus.TlsMatched)
            {
                var retryBtn = SmallBtn("复测", () => { _ = RunPostDeployTlsProbeAsync(plan.Target, plan.Remote, userInitiated: true); });
                retryBtn.MinHeight = 32;
                retryBtn.Padding = new Thickness(10, 3, 10, 3);

                var rightActions = new List<UIElement> { retryBtn, Gap(8) };
                if (session != null && hasLocal && localId != activePrimaryId && nodes.TryGetValue(localId, out var deployedNode))
                {
                    if (NodeSwitchPolicy.CanBindAsSecondary(activePrimaryId, activePrimaryNode, localId, deployedNode) &&
                        activeSecondaryId != localId)
                    {
                        var bindSecBtn = SmallBtn("设为当前副出口并重连", () =>
                        {
                            _ = During(() => BindSecondaryAndApplyAsync(activePrimaryId, localId, applyRoleDefaultIfBlank: true, returnPage: 0));
                        }, primary: true);
                        bindSecBtn.MinHeight = 34;
                        bindSecBtn.Padding = new Thickness(12, 4, 12, 4);
                        bindSecBtn.FontSize = 12.6;
                        bindSecBtn.Background = BrushOf("#1E5AA8");
                        bindSecBtn.BorderBrush = BrushOf("#1E5AA8");
                        rightActions.Add(bindSecBtn);
                        rightActions.Add(Gap(8));
                    }
                    var switchBtn = SmallBtn("切换为主节点并重连", () =>
                    {
                        RequestSeamlessReconnect(localId, $"正在平滑断开并切换至「{deployedNode.Name}」…", returnPage: 0);
                    }, primary: activeSecondaryId == localId);
                    switchBtn.MinHeight = 34;
                    switchBtn.Padding = new Thickness(12, 4, 12, 4);
                    switchBtn.FontSize = 12.6;
                    rightActions.Add(switchBtn);
                }
                else
                {
                    var goConnectBtn = SmallBtn(session != null ? "返回首页" : "立即前往连接 →", () =>
                    {
                        if (session == null && hasLocal) current = localId;
                        Go(0);
                    }, primary: true);
                    goConnectBtn.MinHeight = 34;
                    goConnectBtn.Padding = new Thickness(14, 4, 14, 4);
                    goConnectBtn.FontSize = 13;
                    goConnectBtn.Background = BrushOf("#0E6F5E");
                    goConnectBtn.BorderBrush = BrushOf("#0E6F5E");
                    rightActions.Add(goConnectBtn);
                }

                string routeTag = res.UsedPhysicalUplink ? "物理网卡直连通过" : "直连校验通过";
                var header = Apart(
                    Row(Label(cardTitle, 14.5, Ink, true), Gap(8), Badge(routeTag, "#0E6F5E", "#D8F2E8")),
                    Row([.. rightActions]));

                var passDot = new Border
                {
                    Width = 18,
                    Height = 18,
                    CornerRadius = new CornerRadius(9),
                    Background = BrushOf("#0E6F5E"),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = new TextBlock
                    {
                        Text = "✓",
                        FontSize = 11,
                        FontWeight = FontWeights.Bold,
                        Foreground = Brushes.White,
                        HorizontalAlignment = HorizontalAlignment.Center,
                        VerticalAlignment = VerticalAlignment.Center
                    }
                };
                string passText = realityMode
                    ? $"本机物理网络直连 {res.Port} 端口校验通过 · TCP {res.TcpMs}ms · TLS {res.TlsMs}ms · 真实公网 CA 证书匹配"
                    : $"本机物理网络直连 {res.Port} 端口校验通过 · TCP {res.TcpMs}ms · TLS {res.TlsMs}ms · 证书指纹完全匹配";
                var passRow = Row(
                    passDot,
                    Gap(7),
                    Label(passText, 12.8, "#0E6F5E", true));
                string subText = realityMode
                    ? $"REALITY 伪装目标 {effectiveSni} · 回落证书前缀 {res.ServerCertPrefix}… · 主动探测完全呈现真实公网大站，可直接连接。"
                    : $"SNI {effectiveSni} · 证书前缀 {res.ServerCertPrefix}… · 已绕开本机虚拟网卡实测，可直接回到首页一键连接。";
                var subLine = Label(subText, 11.6, Muted);

                var okCard = PanelCard(Stack(header, Gap(0, 5), passRow, Gap(0, 2), subLine), 14, "#ECF8F4", 13);
                okCard.BorderBrush = BrushOf("#A8DBC9");
                okCard.Padding = new Thickness(16, 9, 16, 9);
                okCard.Margin = new Thickness(0, 7, 0, 0);
                return okCard;
            }

            bool isDanger = res.Status is PortProbeStatus.TlsFingerprintMismatch or PortProbeStatus.Error;
            string cardBg = isDanger ? "#FFF4F2" : "#FFF8EC";
            string cardBorder = isDanger ? "#EBC4BC" : "#F0D6A8";
            string accentFg = isDanger ? "#AA3B2C" : "#8F5700";
            string badgeBg = isDanger ? "#FCE8E4" : "#FFF0D1";
            string badgeLabel = res.Status switch
            {
                PortProbeStatus.TimeoutBlocked => "超时 / 疑似阻断",
                PortProbeStatus.PortClosedRefused => "端口被拒绝",
                PortProbeStatus.TlsFingerprintMismatch => realityMode ? "伪装 CA 校验未通过" : "证书指纹不匹配",
                _ => "校验未通过"
            };

            string headline = res.Status switch
            {
                PortProbeStatus.TimeoutBlocked => $"⚠️ 服务端已正常运行，但本机物理直连 {res.Port} 端口超时",
                PortProbeStatus.PortClosedRefused => $"⚠️ 服务端已配置，但本机物理直连 {res.Port} 端口被拒绝（RST）",
                PortProbeStatus.TlsFingerprintMismatch => realityMode
                    ? $"⚠️ 端口可连通，但 REALITY 回落证书未通过 {effectiveSni} 公网 CA 校验"
                    : $"⚠️ 端口可连通，但 TLS 证书指纹不匹配（收到 {res.ServerCertPrefix}…）",
                _ => $"⚠️ {res.Summary}"
            };

            string detailCopy = res.Status == PortProbeStatus.TimeoutBlocked
                ? $"部署时已自动尝试放行系统 ufw/firewalld；请检查云商控制台安全组是否放行 TCP {res.Port}。若已放行仍超时，可能是国内单端口阻断，可点击「改用 8443 端口重部署」或在云商后台更换公网 IP。"
                : res.Detail;

            var recheckBtn = SmallBtn("重试端口校验", () => { _ = RunPostDeployTlsProbeAsync(plan.Target, plan.Remote, userInitiated: true); });
            recheckBtn.MinHeight = 31;
            recheckBtn.Padding = new Thickness(11, 3, 11, 3);

            var actionList = new List<UIElement> { recheckBtn };
            if (res.Port != 8443)
            {
                var switch8443Btn = SmallBtn("改用 8443 端口重部署", () => { _ = During(() => RedeployOn8443Async(plan)); }, primary: true);
                switch8443Btn.MinHeight = 31;
                switch8443Btn.Padding = new Thickness(12, 3, 12, 3);
                switch8443Btn.Background = BrushOf("#A15308");
                switch8443Btn.BorderBrush = BrushOf("#A15308");
                actionList.Add(Gap(8));
                actionList.Add(switch8443Btn);
            }

            var failHeader = Apart(
                Row(Label(cardTitle, 14.8, Ink, true), Gap(8), Badge(badgeLabel, accentFg, badgeBg)),
                Row([.. actionList]));

            var failCard = PanelCard(
                Stack(failHeader, Gap(0, 5), Label(headline, 12.8, accentFg, true), Gap(0, 2), Label(detailCopy, 12, Muted)),
                14, cardBg, 13);
            failCard.BorderBrush = BrushOf(cardBorder);
            failCard.Padding = new Thickness(16, 10, 16, 10);
            failCard.Margin = new Thickness(0, 8, 0, 0);
            return failCard;
        }

        UIElement BuildMembersCard(DeploymentPlan plan)
        {
            var r = plan.Remote;
            if (!r.SupportsMembers)
            {
                var upgradeHeader = Apart(
                    Label("成员与副机凭据（熟人合租）", 15, Ink, true),
                    Badge("需服务端 0.7.0", "#AA6B00", "#FFF2DA"));
                var upgradeBody = Label(
                    $"当前 AnyTLS 服务端版本为 {r.Version}。点击下方「更新服务」原地升级至 {bundle}（保留原证书与主密钥，现有客户端零重配）即可启用多设备独立凭据签发与零中断一键吊销。",
                    12.8, Muted);
                var upgradeCard = PanelCard(Stack(upgradeHeader, Gap(0, 6), upgradeBody), 14, "#FFFBF2", 14);
                upgradeCard.BorderBrush = BrushOf("#F0D6A8");
                upgradeCard.Padding = new Thickness(16, 10, 16, 10);
                upgradeCard.Margin = new Thickness(0, 8, 0, 0);
                return upgradeCard;
            }

            if (memberListServerId != r.ID)
            {
                memberList = null;
                memberError = null;
                memberListServerId = r.ID;
            }

            if (!preview && memberList == null && !memberLoading && memberError == null)
                _ = LoadMembersAsync(plan, userInitiated: false);

            int maxMembers = memberList is { MaxMembers: > 0 } ? memberList.MaxMembers : (r.MaxMembers > 0 ? r.MaxMembers : Deployment.MaxTlsMembers);
            int activeCount = memberList != null
                ? memberList.Members.Count(m => m.IsActive && !m.IsOwner)
                : r.ActiveMembers;
            bool atLimit = activeCount >= maxMembers;

            var refreshBtn = SmallBtn(memberLoading ? "读取中…" : "刷新成员", () => { _ = LoadMembersAsync(plan, userInitiated: true); });
            refreshBtn.MinHeight = 29;
            refreshBtn.Padding = new Thickness(10, 3, 10, 3);
            refreshBtn.FontSize = 12;
            refreshBtn.IsEnabled = !memberLoading;

            var issueBtn = SmallBtn("+ 签发新凭据", () => { _ = TryAsync(IssueMemberFlow); }, primary: true);
            issueBtn.MinHeight = 29;
            issueBtn.Padding = new Thickness(12, 3, 12, 3);
            issueBtn.FontSize = 12;
            issueBtn.Background = BrushOf("#0E6F5E");
            issueBtn.BorderBrush = BrushOf("#0E6F5E");
            issueBtn.IsEnabled = !memberLoading && !atLimit;
            if (atLimit)
                issueBtn.ToolTip = $"已达上限 {maxMembers}，请先吊销不再使用的成员。";

            bool supportsSub = Deployment.SupportsTlsSubscriptions(r);
            var subCapBadge = supportsSub
                ? MiniBadge("支持专属订阅", "#0E6F5E", "#E2F4EE")
                : MiniBadge($"升级 {bundle} 启用订阅", "#AA6B00", "#FFF2DA");
            if (!supportsSub)
                subCapBadge.ToolTip = $"当前服务端为 0.7.x，点击「更新服务」原地升级至 {bundle} 后可启用复用 :443 的托管专属订阅。";

            var header = Apart(
                Row(
                    Label("成员与副机凭据（熟人合租）", 15, Ink, true),
                    Gap(8),
                    Badge($"活跃 {activeCount} / {maxMembers}", atLimit ? "#AA6B00" : "#0E6F5E", atLimit ? "#FFF2DA" : "#E2F4EE"),
                    Gap(7),
                    subCapBadge),
                Row(refreshBtn, Gap(8), issueBtn));

            string subNote = supportsSub
                ? "各成员独立 32B PSK，建议 2–4 人熟人合租维护纯净 IP；统计仅含连接数与总流量，绝不记录任何访问域名或目标 IP。"
                : $"各成员独立 32B PSK，建议 2–4 人熟人合租维护纯净 IP（升级至 {bundle} 可启用复用 :443 的托管专属订阅）；统计仅含连接数与总流量，绝不记录任何访问域名或目标 IP。";
            var subtitle = Label(subNote, 11.8, Muted);
            subtitle.Margin = new Thickness(0, 3, 0, 5);

            var rows = Stack();
            if (memberLoading && memberList == null)
            {
                rows.Children.Add(Label("正在通过 SSH 读取成员列表与匿名流量统计…", 12.5, Muted));
            }
            else if (memberError != null && memberList == null)
            {
                var warnText = Label($"读取成员列表失败：{memberError}  点击右上角「刷新成员」重试。", 12.5, "#AA6B00");
                var warnBox = new Border
                {
                    Background = BrushOf("#FFF8EC"),
                    BorderBrush = BrushOf("#F0D6A8"),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(10, 7, 10, 7),
                    Child = warnText
                };
                rows.Children.Add(warnBox);
            }
            else if (memberList != null)
            {
                var ordered = memberList.Members
                    .OrderByDescending(m => m.IsOwner)
                    .ThenByDescending(m => m.IsActive)
                    .ToArray();

                if (ordered.Length == 0)
                {
                    rows.Children.Add(Label("暂无成员记录，点击「+ 签发新凭据」即可添加副机或亲友设备。", 12.5, Muted));
                }
                else
                {
                    foreach (var member in ordered)
                    {
                        var nameText = Label(member.Label, 13.5, member.IsRevoked ? Muted : Ink, true);
                        nameText.MaxWidth = 220;
                        nameText.TextTrimming = TextTrimming.CharacterEllipsis;
                        nameText.TextWrapping = TextWrapping.NoWrap;

                        var statusPill = member.IsOwner
                            ? MiniBadge("主凭据", "#0E6F5E", "#E2F4EE")
                            : member.IsActive
                                ? MiniBadge("活跃", "#0E6F5E", "#E2F4EE")
                                : MiniBadge("已吊销", "#607680", "#EAEFF1");

                        var topItems = new List<UIElement>
                        {
                            nameText,
                            Gap(7),
                            MemberDialogs.MemberIdBadge(member.IsOwner ? "owner" : member.Id),
                            Gap(7),
                            statusPill
                        };
                        if (member.IsActive && !member.IsOwner && member.HasSubscription)
                        {
                            topItems.Add(Gap(6));
                            topItems.Add(MiniBadge("专属订阅已启用", "#0E6F5E", "#E2F4EE"));
                        }
                        var topLine = Row([.. topItems]);

                        string subCopy = member.IsRevoked
                            ? $"已于 {MemberDialogs.FormatMemberTime(member.RevokedUtc)} 吊销 · 密钥已永久抹除"
                            : $"在线 {member.ActiveSessions} · 累计 {MemberDialogs.FormatMemberBytes(member.RxBytes, member.TxBytes)} · 签发 {MemberDialogs.FormatMemberTime(member.CreatedUtc)}";
                        var subLine = Label(subCopy, 11.8, Muted);
                        subLine.TextTrimming = TextTrimming.CharacterEllipsis;
                        subLine.TextWrapping = TextWrapping.NoWrap;

                        UIElement rightAction;
                        if (member.IsOwner)
                        {
                            rightAction = Badge("不可吊销", "#607680", "#EFF4F6");
                        }
                        else if (member.IsActive)
                        {
                            var captured = member;
                            var rotateBtn = SmallBtn(
                                member.HasSubscription ? "重发邀请" : "生成邀请",
                                () => { _ = TryAsync(() => RotateMemberSubFlow(captured)); });
                            rotateBtn.MinHeight = 27;
                            rotateBtn.Padding = new Thickness(9, 2, 9, 2);
                            rotateBtn.FontSize = 12;
                            rotateBtn.IsEnabled = supportsSub && !memberLoading;
                            rotateBtn.Foreground = BrushOf(supportsSub ? "#0E6F5E" : Muted);
                            rotateBtn.ToolTip = supportsSub
                                ? "零中断刷新该成员的 :443 专属订阅口令，并弹出可一键复制的微信拼车邀请卡"
                                : $"升级服务端至 {bundle} 后可启用托管专属订阅。";
                            var revokeBtn = MemberDialogs.DangerSmallBtn("一键吊销", () => { _ = TryAsync(() => RevokeMemberFlow(captured)); });
                            revokeBtn.MinHeight = 27;
                            revokeBtn.Padding = new Thickness(10, 2, 10, 2);
                            revokeBtn.FontSize = 12;
                            rightAction = Row(rotateBtn, Gap(6), revokeBtn);
                        }
                        else
                        {
                            var captured = member;
                            var pruneBtn = SmallBtn("清理记录", () => { _ = TryAsync(() => PruneMemberFlow(captured)); });
                            pruneBtn.MinHeight = 27;
                            pruneBtn.Padding = new Thickness(10, 2, 10, 2);
                            pruneBtn.FontSize = 12;
                            pruneBtn.Foreground = BrushOf("#567079");
                            rightAction = pruneBtn;
                        }

                        var rowBorder = new Border
                        {
                            Background = BrushOf(member.IsRevoked ? "#F7F9FA" : "#FFFFFF"),
                            BorderBrush = BrushOf(member.IsRevoked ? "#E4EAEC" : "#DFE8EA"),
                            BorderThickness = new Thickness(1),
                            CornerRadius = new CornerRadius(9),
                            Padding = new Thickness(11, 5, 11, 5),
                            Margin = new Thickness(0, 4, 0, 0),
                            Child = Apart(Stack(topLine, Gap(0, 1), subLine), rightAction)
                        };
                        rows.Children.Add(rowBorder);
                    }
                }
            }

            var card = PanelCard(Stack(header, subtitle, rows), 14, "#FFFFFF", 14);
            card.Padding = new Thickness(16, 9, 16, 9);
            card.Margin = new Thickness(0, 8, 0, 0);
            return card;
        }

        async Task TryAsync(Func<Task> action)
        {
            try { await action(); }
            catch (Exception ex) { Say(Message(ex), true); }
        }

        void UpdateManagedCredentialStrip()
        {
            if (authMode != 0 || preview)
            {
                managedCredHost.Visibility = Visibility.Collapsed;
                managedCredHost.Child = null;
                return;
            }
            string h = host.Text.Trim();
            if (!int.TryParse(sshPort.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int sp))
            {
                managedCredHost.Visibility = Visibility.Collapsed;
                managedCredHost.Child = null;
                return;
            }
            var found = SshBootstrap.FindManagedSshCredentials(storage, h, sp);
            if (found is not { } creds)
            {
                managedCredHost.Visibility = Visibility.Collapsed;
                managedCredHost.Child = null;
                return;
            }

            var useBtn = SmallBtn("使用已存密钥", () =>
            {
                syncing = true;
                try
                {
                    identity.Text = creds.IdentityPath;
                    known.Text = creds.KnownHostsPath;
                    authMode = 1;
                }
                finally { syncing = false; }
                Remember();
                Refresh();
                Say("已自动加载此服务器的托管 Ed25519 密钥与主机指纹，点击「检查服务器」即可继续。");
            }, primary: true);
            useBtn.MinHeight = 27;
            useBtn.Padding = new Thickness(10, 2, 10, 2);
            useBtn.FontSize = 12;
            useBtn.Background = BrushOf("#0E6F5E");
            useBtn.BorderBrush = BrushOf("#0E6F5E");

            managedCredHost.Child = Apart(
                Label("✓ 已检测到此服务器的托管 Ed25519 密钥，可直接切换使用，无需再填密码", 12.2, "#0E6F5E", true),
                useBtn);
            managedCredHost.Visibility = Visibility.Visible;
        }

        void UpdateBootstrapSummaryStrip()
        {
            var activeBoot = ActiveBootstrapResult();
            if (authMode != 1 || activeBoot == null)
            {
                bootstrapSummaryHost.Visibility = Visibility.Collapsed;
                bootstrapSummaryHost.Child = null;
                return;
            }
            string lockTag = activeBoot.PasswordAuthLocked || IsSshLockedForCurrent()
                ? "✓ 已生成专属 Ed25519 密钥 · 已锁死仅密钥登录 · 初始密码已销毁"
                : "✓ 已生成专属 Ed25519 密钥 · 纯密钥免密已验通 · 初始密码已销毁";
            string shortFp = activeBoot.HostFingerprint.Length > 28
                ? activeBoot.HostFingerprint[..28] + "…"
                : activeBoot.HostFingerprint;
            var fpLabel = Label(shortFp, 11.2, Muted);
            fpLabel.ToolTip = activeBoot.HostFingerprint;
            bootstrapSummaryHost.Child = Apart(
                Label(lockTag, 12, "#0E6F5E", true),
                fpLabel);
            bootstrapSummaryHost.Visibility = Visibility.Visible;
        }

        void ResetToNewServerWizard()
        {
            syncing = true;
            try
            {
                host.Text = "";
                sshPort.Text = "22";
                user.Text = "root";
                protocol.SelectedIndex = 3;
                port.Text = "443";
                sni.Text = DeployTarget.DefaultTlsSni;
                wanDev.Text = "";
                identity.Text = "";
                known.Text = "";
                initialPwd.Clear();
                authMode = 0;
                tlsAdvancedExpanded = false;
                runningConfigExpanded = false;
            }
            finally { syncing = false; }
            checkedPlan = null;
            ResetMembers();
            ResetProbes();
            Refresh();
            Say(session != null
                ? "已切换至第二台服务器部署向导（当前连接不断连）；填入公网 IPv4 与一次性初始密码即可一键配置。"
                : "已切换至新服务器部署向导，填入云商公网 IPv4 与一次性初始密码即可一键配置。");
        }

        void UpdateSavedTargetsStrip()
        {
            if (protocol.SelectedIndex == 2 || (savedTargets.Length == 0 && session == null))
            {
                savedTargetsHost.Visibility = Visibility.Collapsed;
                savedTargetsHost.Child = null;
                return;
            }

            string curHost = host.Text.Trim();
            int.TryParse(sshPort.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int curSshPort);
            string curMode = protocol.SelectedIndex switch { 0 => "wg", 1 => "awg", 3 => "tls", _ => "" };

            var addNewBtn = SmallBtn(session != null ? "＋ 部署第二台服务器" : "＋ 部署新服务器", ResetToNewServerWizard);
            addNewBtn.MinHeight = 26;
            addNewBtn.Padding = new Thickness(10, 2, 10, 2);
            addNewBtn.FontSize = 11.8;
            AutomationProperties.SetName(addNewBtn, "部署新服务器");

            var pillsWrap = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
            foreach (var item in savedTargets)
            {
                var targetItem = item;
                bool isCurrent =
                    string.Equals(targetItem.Host, curHost, StringComparison.OrdinalIgnoreCase) &&
                    targetItem.SshPort == curSshPort &&
                    string.Equals(targetItem.Mode, curMode, StringComparison.OrdinalIgnoreCase);
                bool isLiveTarget = IsTargetActiveServer(targetItem.Host);

                string displayLabel = string.IsNullOrWhiteSpace(targetItem.Label)
                    ? targetItem.Host
                    : targetItem.Label;
                string protoTag = targetItem.Mode switch
                {
                    "tls" => "AnyTLS",
                    "awg" => "AWG",
                    _ => "WG"
                };

                var labelBlock = Label(displayLabel, 12.2, isCurrent ? Green : Ink, true);
                labelBlock.MaxWidth = 155;
                labelBlock.TextTrimming = TextTrimming.CharacterEllipsis;
                labelBlock.TextWrapping = TextWrapping.NoWrap;

                var hostBlock = Label($"{targetItem.Host}:{targetItem.SshPort}", 11.2, Muted);
                hostBlock.TextWrapping = TextWrapping.NoWrap;

                var protoPill = MiniBadge(
                    protoTag,
                    targetItem.Mode == "tls" ? "#0E6F5E" : "#4A656E",
                    targetItem.Mode == "tls" ? "#DFF4EC" : "#EBF1F3");

                var pillItems = new List<UIElement> { labelBlock, Gap(6), hostBlock, Gap(6), protoPill };
                if (isLiveTarget)
                {
                    pillItems.Add(Gap(5));
                    pillItems.Add(MiniBadge("连接中", "#0E6F5E", "#D8F2E8"));
                }

                var selectBtn = new Button
                {
                    Content = Row([.. pillItems]),
                    MinHeight = 24,
                    Padding = new Thickness(2, 1, 4, 1),
                    Background = Brushes.Transparent,
                    BorderBrush = Brushes.Transparent,
                    BorderThickness = new Thickness(0),
                    VerticalAlignment = VerticalAlignment.Center,
                    ToolTip = $"点击切换至 {targetItem.User}@{targetItem.Host}:{targetItem.SshPort}（{protoTag} :{targetItem.Port}）"
                };
                AutomationProperties.SetName(selectBtn, "切换服务器 " + displayLabel);
                selectBtn.Click += (_, _) =>
                {
                    syncing = true;
                    try
                    {
                        host.Text = targetItem.Host;
                        sshPort.Text = targetItem.SshPort.ToString(CultureInfo.InvariantCulture);
                        user.Text = targetItem.User;
                        identity.Text = targetItem.IdentityPath;
                        known.Text = targetItem.KnownHostsPath;
                        protocol.SelectedIndex = targetItem.Mode switch
                        {
                            "awg" => 1,
                            "tls" => 3,
                            _ => 0
                        };
                        port.Text = targetItem.Port.ToString(CultureInfo.InvariantCulture);
                        sni.Text = targetItem.Mode == "tls" && Validation.IsPublicRealitySni(targetItem.Sni)
                            ? targetItem.Sni
                            : DeployTarget.DefaultTlsSni;
                        wanDev.Text = targetItem.Mode == "tls" ? targetItem.WanDev : "";
                        tlsAdvancedExpanded = targetItem.Mode == "tls" &&
                            (!string.Equals(sni.Text, DeployTarget.DefaultTlsSni, StringComparison.OrdinalIgnoreCase) ||
                             !string.IsNullOrWhiteSpace(wanDev.Text));
                        initialPwd.Clear();
                        authMode = 1;
                        runningConfigExpanded = false;
                    }
                    finally { syncing = false; }
                    Remember();
                    checkedPlan = null;
                    ResetMembers();
                    ResetProbes();
                    Refresh();
                    Say($"已切换至「{displayLabel}」，直接点「检查服务器」即可维护，无需重填。");
                };

                var removeBtn = new Button
                {
                    Content = "×",
                    Width = 20,
                    Height = 20,
                    MinHeight = 20,
                    Padding = new Thickness(0),
                    FontSize = 12,
                    Background = Brushes.Transparent,
                    BorderBrush = Brushes.Transparent,
                    BorderThickness = new Thickness(0),
                    Foreground = BrushOf("#7A919A"),
                    VerticalAlignment = VerticalAlignment.Center,
                    HorizontalContentAlignment = HorizontalAlignment.Center,
                    Margin = new Thickness(2, 0, 0, 0),
                    ToolTip = "从快捷切换列表中移除（不卸载服务器，也不删除本机节点）"
                };
                AutomationProperties.SetName(removeBtn, "移除已保存服务器 " + displayLabel);
                removeBtn.Click += (_, _) =>
                {
                    if (preview) return;
                    if (MessageBox.Show(
                        this,
                        $"确定从「已保存服务器」快捷列表中移除「{displayLabel}」（{targetItem.Host}:{targetItem.SshPort}）吗？\n\n仅移除快捷连接记录，不会影响服务器运行或本机已保存节点。",
                        "移除服务器记录 · 行舟 Connect",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Question,
                        MessageBoxResult.No) != MessageBoxResult.Yes)
                        return;
                    try
                    {
                        savedTargets = targetStore.Remove(targetItem.Id);
                        Refresh();
                        Say($"已从已保存服务器列表中移除「{displayLabel}」。");
                    }
                    catch (Exception ex) { Say(Message(ex), true); }
                };

                var pillBorder = new Border
                {
                    Background = BrushOf(isCurrent ? "#E8F6F2" : "#F7FAFB"),
                    BorderBrush = BrushOf(isCurrent ? "#0E6F5E" : "#D8E3E6"),
                    BorderThickness = new Thickness(isCurrent ? 1.5 : 1),
                    CornerRadius = new CornerRadius(9),
                    Padding = new Thickness(7, 3, 5, 3),
                    Margin = new Thickness(0, 0, 8, 5),
                    Child = Row(selectBtn, removeBtn)
                };
                pillsWrap.Children.Add(pillBorder);
            }

            if (pillsWrap.Children.Count > 0)
            {
                savedTargetsHost.Child = Stack(
                    Apart(
                        Row(Label("已保存服务器（点击即切）", 13.5, Ink, true), Gap(8), MiniBadge($"{savedTargets.Length} 台", Green, "#E2F4EE")),
                        addNewBtn),
                    pillsWrap);
            }
            else
            {
                savedTargetsHost.Child = Apart(
                    Row(Label("已保存服务器（点击即切）", 13.5, Ink, true), Gap(8), Label("当前连接运行中，可直接部署第二台服务器组成双出口", 12, Muted)),
                    addNewBtn);
            }
            savedTargetsHost.Visibility = Visibility.Visible;
        }

        void UpdateLiveSessionStrip()
        {
            if (session == null || protocol.SelectedIndex == 2)
            {
                liveSessionHost.Visibility = Visibility.Collapsed;
                liveSessionHost.Child = null;
                return;
            }
            string activeName = activePrimaryNode?.Name ?? "主节点";
            bool targetIsActive = IsTargetActiveServer(host.Text);
            if (targetIsActive)
            {
                var newSecondBtn = SmallBtn("＋ 部署第二台服务器", ResetToNewServerWizard);
                newSecondBtn.MinHeight = 26;
                newSecondBtn.Padding = new Thickness(10, 2, 10, 2);
                newSecondBtn.FontSize = 11.8;

                var discBtn = SmallBtn("断开当前连接", () => session?.Stop());
                discBtn.MinHeight = 26;
                discBtn.Padding = new Thickness(10, 2, 10, 2);
                discBtn.FontSize = 11.8;

                liveSessionHost.Background = BrushOf("#FFF8EC");
                liveSessionHost.BorderBrush = BrushOf("#F0D6A8");
                liveSessionHost.Child = Apart(
                    Row(MiniBadge("正承载当前连接", "#8F5700", "#FFEBC8"), Gap(8),
                        Label($"「{activeName}」运行中 · 检查/校验/成员管理不断连；升级/重启/卸载确认后自动先断开。", 12.1, "#7A4B00")),
                    Row(newSecondBtn, Gap(6), discBtn));
            }
            else
            {
                liveSessionHost.Background = BrushOf("#EEF8F4");
                liveSessionHost.BorderBrush = BrushOf("#B8DFD3");
                liveSessionHost.Child = Apart(
                    Row(MiniBadge("不断连部署第 2 台", "#0E6F5E", "#D8F2E8"), Gap(8),
                        Label($"当前「{activeName}」保持连接 · 可直接部署或管理第二台服务器，完成后一键绑定副出口并重连。", 12.1, "#0E6F5E")),
                    Gap(0));
            }
            liveSessionHost.Visibility = Visibility.Visible;
        }

        void Refresh()
        {
            bool tcp = protocol.SelectedIndex == 2;
            bool tls = protocol.SelectedIndex == 3;
            bool beginner = authMode == 0;
            bool collapseConfigForReadyTls =
                !tcp && tls && checkedPlan is { Target.Mode: "tls", Remote: { Running: true, CanClaim: false } } && !runningConfigExpanded;

            portTitle.Text = tls ? "TCP 端口" : "UDP 端口";
            AutomationProperties.SetName(port, tls ? "TCP 端口" : "UDP 端口");

            stepperHost.Visibility = tcp ? Visibility.Collapsed : Visibility.Visible;
            UpdateSavedTargetsStrip();
            UpdateLiveSessionStrip();
            login.Visibility = tcp || collapseConfigForReadyTls ? Visibility.Collapsed : Visibility.Visible;
            service.Visibility = collapseConfigForReadyTls ? Visibility.Collapsed : Visibility.Visible;
            beginnerPanel.Visibility = beginner ? Visibility.Visible : Visibility.Collapsed;
            advancedPanel.Visibility = beginner ? Visibility.Collapsed : Visibility.Visible;
            sshPortHint.Visibility = beginner ? Visibility.Visible : Visibility.Collapsed;
            loginBadge.Child = Label(beginner ? "SSH · 一次性密码转密钥" : "SSH · 公钥验证", 12, Green, true);
            StyleModeSwitch();

            if (!tcp && tls && checkedPlan is { Target.Mode: "tls", Remote: { Running: true, CanClaim: false } } activeTlsPlan)
            {
                string lockSummary = IsSshLockedForCurrent() ? " · 已锁死 SSH 仅密钥" : "";
                var toggleCfgBtn = SmallBtn(runningConfigExpanded ? "收起连接参数 ▴" : "修改连接与端口参数 ▾", () =>
                {
                    runningConfigExpanded = !runningConfigExpanded;
                    Refresh();
                });
                toggleCfgBtn.MinHeight = 26;
                toggleCfgBtn.Padding = new Thickness(9, 2, 9, 2);
                toggleCfgBtn.FontSize = 11.8;

                compactTargetHost.Child = Apart(
                    Row(
                        Badge("已连接目标", Green, "#E2F4EE"),
                        Gap(8),
                        Label($"{activeTlsPlan.Target.User}@{activeTlsPlan.Target.Host}:{activeTlsPlan.Target.SshPort}  ·  AnyTLS TCP :{activeTlsPlan.Target.Port}{lockSummary}", 12.5, Ink, true)),
                    toggleCfgBtn);
                compactTargetHost.Visibility = Visibility.Visible;
            }
            else
            {
                compactTargetHost.Visibility = Visibility.Collapsed;
                compactTargetHost.Child = null;
            }

            if (!tcp)
            {
                UpdateStepper(tls);
                UpdateManagedCredentialStrip();
                UpdateBootstrapSummaryStrip();
            }

            port.IsEnabled = !tcp;
            tlsToolsRow.Visibility = tls ? Visibility.Visible : Visibility.Collapsed;
            advancedToggleBtn.Content = tlsAdvancedExpanded
                ? "▾ 收起高级选项：伪装域名 SNI / 遥测网卡"
                : "▸ 展开高级选项：伪装域名 SNI / 遥测网卡（默认即可）";
            tlsExtraRow.Visibility = tls && tlsAdvancedExpanded ? Visibility.Visible : Visibility.Collapsed;
            hint.Visibility = tls ? Visibility.Collapsed : Visibility.Visible;

            var donor = GetPolicyDonor();
            if (!tcp && donor != null)
            {
                inheritRulesCheck.Content = $"部署后自动沿用当前节点分流规则（共 {donor.Apps.Length} 条应用 / {donor.Sites.Length} 条网站，免手动导出导入）";
                inheritRulesCheck.Visibility = Visibility.Visible;
            }
            else
            {
                inheritRulesCheck.Visibility = Visibility.Collapsed;
            }

            Tools.Children.Clear();
            if (tls) AddActions(Tools, Btn("导入已有 tls-nodes.json", PickTlsNodes));
            AddActions(Tools, Btn("复制手动命令", CopyManualCommand));

            details.Children.Clear();
            Buttons.Children.Clear();

            void Action(string description, string op, bool primary = false)
            {
                var button = ActionButton(description, () => During(() => Apply(op, description)), primary);
                if (op == "uninstall") button.Foreground = BrushOf("#AA3B2C");
                AddActions(Buttons, button);
            }

            if (tcp)
            {
                hint.Text = "纯 TCP 使用现有 SSH 服务，不安装行舟网关。通过可信控制台核对主机公钥。";
                details.Children.Add(PanelCard(Stack(Label("SSH 转发", 16, Ink, true), Gap(0, 7),
                    Label("请使用允许 TCP 转发的独立非 root 账户。此方式无法承载 UDP。", 14, Muted),
                    Gap(0, 12), Label("cat /etc/ssh/ssh_host_ed25519_key.pub", 14, Green))));
                AddActions(Buttons, Btn("设置 TCP 节点", () => NewNode(Protocol.Tcp), true));
                Say("不会改动主机上的 SSH 设置。");
                return;
            }

            hint.Text = tls
                ? $"内置 xz-server {bundle}（ARM64 / x86-64）独立部署 xingzhou-tls.service，自动放行系统防火墙并开启 BBR 4MiB 优化。"
                : DeployTarget.PrivateV4(host.Text.Trim())
                    ? $"私网模式 · 仅监听所填地址，仅接受本机直连网卡 IPv4。内置 xz-server {bundle} 兼容 0.1.0-preview.3 至 0.9.0 升级与回滚。"
                    : $"自动选择 ARM64 或 x86-64（xz-server {bundle} 兼容 0.1.0-preview.3 至 0.9.0 升级）。请按需放行所选 UDP 端口。";

            if (checkedPlan is not { } plan)
            {
                if (beginner)
                {
                    var guideCard = PanelCard(Stack(
                        Apart(Label("新手 4 步零门槛自建向导", 15, Ink, true), Badge("REALITY 防阻断 · 零落盘")),
                        Gap(0, 4),
                        Label($"填入云商提供的公网 IPv4、SSH 端口与一次性初始密码后，点右下角「① 初始化密钥并检查服务器」：行舟将在内存完成密码转专属 Ed25519 密钥、防锁死关闭密码登录，并一键部署 {bundle} AnyTLS REALITY（伪装 {DeployTarget.DefaultTlsSni} 免域名免证书、自动放行防火墙、BBR 优化与 443 物理直连校验）。", 12.5, Muted)),
                        13, "#F0F8F6", 13);
                    guideCard.Padding = new Thickness(16, 9, 16, 9);
                    guideCard.Margin = new Thickness(0);
                    details.Children.Add(guideCard);
                    AddActions(Buttons, ActionButton("① 初始化密钥并检查服务器", () => During(BootstrapAndInspect), true));
                    Say("初始密码仅经 Windows 一次性内存管道单次使用，核对主机指纹后自动转为专属 Ed25519 密钥并立即销毁。");
                }
                else if (tls)
                {
                    var tlsIntro = PanelCard(Stack(
                        Apart(Label("AnyTLS (REALITY 防阻断) 一键部署与维护", 15.5, Ink, true), Badge("全程零明文落盘")),
                        Gap(0, 5),
                        Label($"自动识别 ARM64 / x86-64，上传内置 xz-server {bundle}、生成 X25519 REALITY 密钥与 PSK（伪装真实公网大站 {DeployTarget.DefaultTlsSni} + 首包分片随机填充，无需域名与自签证书）、配置受限 systemd 服务、放行防火墙并开启 BBR 4MiB，经加密 SSH 直入本机 DPAPI 并校验物理直连端口。", 13, Muted)),
                        14, "#F0F8F6", 13);
                    tlsIntro.Padding = new Thickness(16, 10, 16, 10);
                    tlsIntro.Margin = new Thickness(0);
                    details.Children.Add(tlsIntro);
                    AddActions(Buttons, ActionButton("检查服务器", () => During(InspectCore), true));
                    Say("检查会临时上传校验程序，不安装服务；若已有 AnyTLS 部署将显示更新、回滚与成员凭据管理。");
                }
                else
                {
                    var wgIntro = PanelCard(Stack(Label("首次部署或维护", 15.5, Ink, true), Gap(0, 5),
                        Label($"检查主机后可一键安装并导入节点。已有 0.1.0-preview.3、0.3.0、0.4.0、0.4.1、0.5.0、0.5.1、0.6.0、0.7.0、0.7.1、0.7.2、0.8.0 或 {bundle} 部署会显示版本、更新与回滚操作。", 13.5, Muted)), 16, "#F0F8F6");
                    wgIntro.Margin = new Thickness(0);
                    details.Children.Add(wgIntro);
                    AddActions(Buttons, ActionButton("检查服务器", () => During(InspectCore), true));
                    Say("检查会临时上传校验程序，不安装服务。");
                }
                return;
            }

            var r = plan.Remote;
            bool isTls = plan.Target.Mode == "tls";
            string label = plan.CanInstall ? "可以安装" : r.Recoverable ? "待回滚" : r.Running ? "运行中" : "待检查";
            var title = Label($"{plan.Name}   /   {plan.Architecture}", 15.5, Ink, true);
            title.MaxWidth = 380;
            title.TextTrimming = TextTrimming.CharacterEllipsis;
            title.TextWrapping = TextWrapping.NoWrap;
            title.HorizontalAlignment = HorizontalAlignment.Left;

            var statusBadge = Badge(label, r.Running || plan.CanInstall ? Green : Warning, r.Running || plan.CanInstall ? "#E2F4EE" : "#FFF2DA");
            UIElement headerRight;
            if (isTls)
            {
                var tlsBadges = new List<UIElement>();
                if (plan.CanInstall || r.IsReality)
                    tlsBadges.Add(Badge("REALITY 防阻断", "#0E6F5E", "#D8F2E8"));
                else
                    tlsBadges.Add(Badge("传统证书钉扎", Warning, "#FFF2DA"));
                tlsBadges.Add(Gap(6));
                tlsBadges.Add(r.BbrEnabled ? Badge("内核 BBR 已开启", Green, "#E2F4EE") : Badge("安装时自动开启 BBR", Warning, "#FFF2DA"));
                tlsBadges.Add(Gap(6));
                tlsBadges.Add(statusBadge);
                headerRight = Row([.. tlsBadges]);
            }
            else
            {
                headerRight = statusBadge;
            }
            var header = Apart(title, headerRight);

            var info = Stack();
            if (isTls)
            {
                string sniShown = string.IsNullOrWhiteSpace(r.SNI) ? plan.Target.EffectiveSni : r.SNI;
                string wanShown = string.IsNullOrWhiteSpace(r.WanDev)
                    ? (string.IsNullOrWhiteSpace(plan.Target.WanDev) ? "自动识别" : plan.Target.WanDev)
                    : r.WanDev;
                if (plan.CanInstall)
                {
                    info.Children.Add(Label($"将安装 AnyTLS {r.Version}（REALITY 伪装 {sniShown} · TCP :{r.Port} · 网卡 {wanShown}），自动放行防火墙、开启 BBR 4MiB，入库后销毁副本。", 12.3, Muted));
                    if (BuildPreProbeBanner(plan.Target) is { } preBanner)
                        info.Children.Add(preBanner);
                }
                else
                {
                    info.Children.Add(Label($"AnyTLS · 版本 {r.Version} · TCP :{r.Port} · 自启{(r.Enabled ? "已开启" : "未开启")} · {(r.Active ? "PID " + r.PID : "未运行或检查未通过")}", 12.8, Muted));
                    string prevPart = !plan.CanInstall && r.Previous != "" ? $" · 可回滚 {r.Previous}" : "";
                    if (r.IsReality)
                    {
                        string pubPrefix = r.RealityPublicKey.Length > 12
                            ? r.RealityPublicKey[..12] + "…"
                            : r.RealityPublicKey;
                        info.Children.Add(Label($"REALITY 伪装目标 {sniShown} · 公钥 {pubPrefix} · ShortID {r.RealityShortID} · 网卡 {wanShown}{prevPart}", 12.2, Muted));
                    }
                    else
                    {
                        string fp = string.IsNullOrWhiteSpace(r.CertSHA256)
                            ? "—"
                            : r.CertSHA256[..Math.Min(12, r.CertSHA256.Length)] + "…";
                        info.Children.Add(Label($"SNI {sniShown} · 证书指纹 {fp} · 网卡 {wanShown}{prevPart}", 12.2, Muted));
                    }
                }
                if (!r.BbrEnabled && !plan.CanInstall)
                    info.Children.Add(Label($"提示：远端当前未使用 BBR 拥塞控制，升级至 {bundle} 或重新部署将自动写入 BBR/4MiB 优化。", 11.8, Muted));
            }
            else
            {
                info.Children.Add(Label(plan.CanInstall
                    ? $"将安装 {r.Version} 并设为开机启动。配置交付后仅保留本机加密副本。"
                    : $"版本 {r.Version}    ·    自启{(r.Enabled ? "已开启" : "未开启")}    ·    {(r.Active ? "PID " + r.PID : "未运行或检查未通过")}", 13.5, Muted));
                if (r.Source != "") info.Children.Add(Label("允许的来源    " + r.Source, 12.8, Muted));
                if (!plan.CanInstall && r.Previous != "") info.Children.Add(Label("可回滚版本    " + r.Previous, 12.8, Muted));
            }

            if (plan.CanUpgrade) info.Children.Add(Label("可切换至内置版本    " + bundle, 12.3, Muted));

            Node? localNode = null;
            bool hasLocal = Guid.TryParseExact(r.ID, "N", out var localId) && nodes.TryGetValue(localId, out localNode);

            // Compact inline tool strip on already-running server summary cards
            var quickActions = new List<UIElement>();
            if (!isTls && r.Source != "" && r.Running && !r.CanClaim && hasLocal)
            {
                var testLanBtn = SmallBtn("测试通道", () => { _ = During(TestLan); });
                testLanBtn.ToolTip = "只通过当前直连网卡收发测试数据并检查两个公网目标的 DNS 和 TLS。不切换网络。";
                quickActions.Add(testLanBtn);
            }
            else if (isTls && r.Running && !r.CanClaim)
            {
                if (hasLocal && localNode != null)
                {
                    var targetNode = localNode;
                    var egressBtn = SmallBtn("测试出口", () => { _ = CheckEgress(targetNode); });
                    egressBtn.ToolTip = "直接通过已加密保存的 AnyTLS 节点验证真实 TLS 出口，不接管本机网络。";
                    quickActions.Add(egressBtn);
                }
                var verifyPortBtn = SmallBtn(postProbeLoading ? "校验中…" : "校验端口连通性", () =>
                {
                    _ = RunPostDeployTlsProbeAsync(plan.Target, r, userInitiated: true);
                });
                verifyPortBtn.IsEnabled = !postProbeLoading;
                verifyPortBtn.ToolTip = "强制经本机物理网卡直连探测该 TCP 端口并校验 TLS 证书 SHA-256 指纹（绕开本机代理/虚拟网卡）。";
                if (quickActions.Count > 0) quickActions.Add(Gap(7));
                quickActions.Add(verifyPortBtn);
            }

            if (!plan.CanInstall && r.Running)
            {
                if (IsSshLockedForCurrent())
                {
                    if (quickActions.Count > 0) quickActions.Add(Gap(7));
                    quickActions.Add(Badge("SSH 已锁死仅密钥", "#0E6F5E", "#E2F4EE"));
                }
                else
                {
                    var lockBtn = SmallBtn("锁死 SSH 仅密钥登录", () => { _ = TryAsync(() => LockSshPasswordFlow(plan)); });
                    lockBtn.ToolTip = "先验证纯密钥免密登录，再关闭 SSH 密码登录防暴力破解（重载后二次复核，防锁死）。";
                    if (quickActions.Count > 0) quickActions.Add(Gap(7));
                    quickActions.Add(lockBtn);
                }
            }

            UIElement cardBody;
            if (quickActions.Count > 0)
            {
                var actionBar = Row([.. quickActions]);
                actionBar.Margin = new Thickness(0, 7, 0, 0);
                cardBody = Stack(header, Gap(0, 3), info, actionBar);
            }
            else
            {
                cardBody = Stack(header, Gap(0, 3), info);
            }

            var summaryCard = PanelCard(cardBody, 14, "#F0F8F6");
            summaryCard.Padding = new Thickness(16, 9, 16, 9);
            summaryCard.Margin = new Thickness(0);
            details.Children.Add(summaryCard);

            if (plan.CanEnableReality)
            {
                string targetRealitySni = Validation.IsPublicRealitySni(plan.Target.EffectiveSni)
                    ? plan.Target.EffectiveSni
                    : DeployTarget.DefaultTlsSni;
                var realityBtn = SmallBtn("一键升级 REALITY 防阻断", () =>
                {
                    _ = During(() => Apply("enable-reality", "升级为 REALITY 防阻断"));
                }, primary: true);
                realityBtn.MinHeight = 33;
                realityBtn.Padding = new Thickness(13, 4, 13, 4);
                realityBtn.FontSize = 12.6;
                realityBtn.Background = BrushOf("#0E6F5E");
                realityBtn.BorderBrush = BrushOf("#0E6F5E");

                var realityCallout = PanelCard(
                    Apart(
                        Stack(
                            Row(Label("建议升级为 REALITY 防阻断伪装", 14.5, "#8F5700", true), Gap(8), Badge("消除 443 动态阻断特征", "#0E6F5E", "#D8F2E8")),
                            Gap(0, 3),
                            Label($"当前服务端使用传统自签证书（SNI: {r.SNI}），跨境链路易触发 443 端口动态阻断。点击右侧一键原地切换为 REALITY（伪装 {targetRealitySni} + 首包分片随机填充），自动同步本机节点并完整保留全部规则与合租成员。", 12.1, "#6F4E12")),
                        realityBtn),
                    14, "#FFF8EC", 13);
                realityCallout.BorderBrush = BrushOf("#F0D6A8");
                realityCallout.Padding = new Thickness(16, 9, 16, 9);
                realityCallout.Margin = new Thickness(0, 7, 0, 0);
                details.Children.Add(realityCallout);
            }

            if (isTls && r.Running && !r.CanClaim && BuildPostProbeCard(plan, hasLocal, localId) is { } probeCard)
                details.Children.Add(probeCard);

            if (isTls && r.Running && !r.CanClaim)
                details.Children.Add(BuildMembersCard(plan));

            AddActions(Buttons, ActionButton("刷新", () => During(InspectCore)));
            if (plan.CanInstall) Action("部署并导入", "install", true);
            else if (r.Recoverable) Action("恢复上次版本", "rollback", true);
            else
            {
                Action("卸载", "uninstall");
                if (r.Enabled) Action("重启服务", "restart");
                if (plan.CanRollback) Action("回滚", "rollback");
                if (r.CanClaim && r.Running) Action("取回节点", "collect", true);
                else if (plan.CanEnableReality)
                {
                    if (plan.CanUpgrade) Action("仅更新二进制", "upgrade");
                    Action("升级为 REALITY 防阻断", "enable-reality", true);
                }
                else if (plan.CanUpgrade) Action("更新服务", "upgrade", true);
                else if (hasLocal)
                {
                    if (session != null && localId != activePrimaryId && localNode != null)
                    {
                        var capturedLocal = localNode;
                        if (NodeSwitchPolicy.CanBindAsSecondary(activePrimaryId, activePrimaryNode, localId, capturedLocal) &&
                            activeSecondaryId != localId)
                        {
                            AddActions(Buttons, ActionButton("设为副出口并重连", () => During(() =>
                                BindSecondaryAndApplyAsync(activePrimaryId, localId, applyRoleDefaultIfBlank: true, returnPage: 0)), true));
                        }
                        AddActions(Buttons, Btn("切换为主节点并重连", () =>
                            RequestSeamlessReconnect(localId, $"正在平滑断开并切换至「{capturedLocal.Name}」…", returnPage: 0)));
                    }
                    else
                    {
                        AddActions(Buttons, Btn(session != null ? "返回首页" : "查看节点", () => { if (session == null) current = localId; Go(0); }, true));
                    }
                }
            }

            Say(plan.CanInstall
                ? (isTls
                    ? "已核对主机与端口，部署将自动放行 ufw/firewalld 并开启 BBR 4MiB 优化，不改动 SSH 或既有 WireGuard 网关。"
                    : "不会改动防火墙、SSH 或默认路由。")
                : r.CanClaim
                    ? "节点待取回，请先完成交付。"
                    : "已核对服务端记录。");
        }

        void Invalidate()
        {
            if (syncing) return;
            checkedPlan = null;
            runningConfigExpanded = false;
            ResetMembers();
            ResetProbes();
            Refresh();
        }

        authBeginnerBtn.Click += (_, _) =>
        {
            if (authMode == 0) return;
            authMode = 0;
            Refresh();
        };
        authAdvancedBtn.Click += (_, _) =>
        {
            if (authMode == 1) return;
            authMode = 1;
            initialPwd.Clear();
            Refresh();
        };
        advancedToggleBtn.Click += (_, _) =>
        {
            tlsAdvancedExpanded = !tlsAdvancedExpanded;
            Refresh();
        };

        foreach (var box in new[] { host, port, user, sshPort, identity, known, sni, wanDev })
            box.TextChanged += (_, _) => Invalidate();
        protocol.SelectionChanged += (_, _) =>
        {
            syncing = true;
            try
            {
                string currentPort = port.Text.Trim();
                if (protocol.SelectedIndex == 3 && currentPort is "" or "51820")
                    port.Text = "443";
                else if (protocol.SelectedIndex is 0 or 1 && currentPort is "" or "443")
                    port.Text = "51820";
            }
            finally { syncing = false; }
            Invalidate();
        };

        if (autoIssueCarpool)
        {
            var tlsSaved = savedTargets.Where(t => t.Mode == "tls").ToArray();
            var carpoolTarget = tlsSaved.FirstOrDefault(t =>
                    Selected != null &&
                    string.Equals(t.Host, Selected.Host, StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(t.IdentityPath))
                ?? tlsSaved.FirstOrDefault(t =>
                    Selected != null &&
                    string.Equals(t.Host, Selected.Host, StringComparison.OrdinalIgnoreCase))
                ?? tlsSaved.FirstOrDefault(t => !string.IsNullOrWhiteSpace(t.IdentityPath))
                ?? tlsSaved.FirstOrDefault();

            syncing = true;
            try
            {
                if (carpoolTarget != null)
                {
                    host.Text = carpoolTarget.Host;
                    sshPort.Text = carpoolTarget.SshPort.ToString(CultureInfo.InvariantCulture);
                    user.Text = carpoolTarget.User;
                    protocol.SelectedIndex = 3;
                    port.Text = carpoolTarget.Port.ToString(CultureInfo.InvariantCulture);
                    sni.Text = Validation.IsPublicRealitySni(carpoolTarget.Sni) ? carpoolTarget.Sni : DeployTarget.DefaultTlsSni;
                    wanDev.Text = carpoolTarget.WanDev;
                    if (!string.IsNullOrWhiteSpace(carpoolTarget.IdentityPath))
                    {
                        identity.Text = carpoolTarget.IdentityPath;
                        known.Text = string.IsNullOrWhiteSpace(carpoolTarget.KnownHostsPath) ? DeployTarget.DefaultHosts : carpoolTarget.KnownHostsPath;
                        authMode = 1;
                    }
                }
                else
                {
                    protocol.SelectedIndex = 3;
                }

                if ((authMode == 0 || string.IsNullOrWhiteSpace(identity.Text)) &&
                    int.TryParse(sshPort.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int parsedSp) &&
                    SshBootstrap.FindManagedSshCredentials(storage, host.Text.Trim(), parsedSp) is { } managedCreds)
                {
                    identity.Text = managedCreds.IdentityPath;
                    known.Text = managedCreds.KnownHostsPath;
                    authMode = 1;
                }
            }
            finally { syncing = false; }
            Remember();
        }

        Refresh();

        if (autoIssueCarpool)
        {
            async Task AutoOpenCarpoolIssueAsync()
            {
                if (!PageAlive()) return;
                if (checkedPlan is { Target.Mode: "tls", Remote: { Running: true, CanClaim: false, SupportsMembers: true } } readyPlan &&
                    readyPlan.Target == ReadTarget())
                {
                    await TryAsync(IssueMemberFlow);
                    return;
                }

                if (authMode == 1 && !string.IsNullOrWhiteSpace(identity.Text) && Validation.IsV4(host.Text.Trim()))
                {
                    await During(async () =>
                    {
                        Say("正在连接服务器准备签发微信拼车邀请卡…");
                        await InspectCore();
                    });
                    if (!PageAlive()) return;
                    if (checkedPlan is { Target.Mode: "tls", Remote: { Running: true, CanClaim: false, SupportsMembers: true } })
                    {
                        await TryAsync(IssueMemberFlow);
                    }
                    else if (checkedPlan is { Target.Mode: "tls", Remote: { Running: true, SupportsMembers: false } })
                    {
                        Say($"当前服务端版本较旧，请先点击「更新服务」升级至 {bundle} 后即可签发拼车邀请卡。", true);
                    }
                    return;
                }

                Say("请先点击检查服务器，完成后即可一键签发拼车邀请卡。");
            }

            _ = Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() => { _ = AutoOpenCarpoolIssueAsync(); }));
        }
#endif
    }
}
