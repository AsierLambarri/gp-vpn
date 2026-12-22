import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.plasma.plasmoid
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.plasma5support as Plasma5Support

PlasmoidItem {
    id: root

    property string vpnStatus: "disconnected" // "disconnected" | "connecting" | "connected"
    property bool gpclientInstalled: true
    property string profileId: ""
    property string profileName: ""
    property string server: ""
    property string vpnIp: ""
    property string tunInterface: ""
    property bool splitTunnel: false
    property bool keepExistingConnections: true
    property int connectedAt: 0
    property string lastError: ""
    property var linkedGoogleAuth: null
    property var profiles: []
    property string activeProfileId: ""
    property string lastRevision: ""
    property bool busy: false
    property string uptimeText: ""

    readonly property string binDir: "$HOME/.local/share/gp-vpn-kde/bin"
    readonly property string cliBin: binDir + "/gp-vpn-cli"
    readonly property string helperBin: binDir + "/gp-vpn-helper"

    switchWidth: Kirigami.Units.gridUnit * 16
    switchHeight: Kirigami.Units.gridUnit * 18

    toolTipMainText: i18n("GlobalProtect VPN")
    toolTipSubText: {
        if (vpnStatus === "connected") {
            if (Plasmoid.configuration.showIpInTooltip && vpnIp)
                return i18n("Connected to %1 (%2)", profileName || server, vpnIp);
            return i18n("Connected to %1", profileName || server);
        }
        if (vpnStatus === "connecting")
            return i18n("Connecting to %1…", profileName || server);
        return i18n("Disconnected");
    }

    function isSafeId(val) {
        return /^[a-zA-Z0-9_-]+$/.test(String(val || ""));
    }

    function updateUptime() {
        if (vpnStatus !== "connected" || connectedAt <= 0) {
            uptimeText = "";
            return;
        }
        var diff = Math.max(0, Math.floor(Date.now() / 1000) - connectedAt);
        var h = Math.floor(diff / 3600);
        var m = Math.floor((diff % 3600) / 60);
        var s = diff % 60;
        if (h > 0)
            uptimeText = h + "h " + (m < 10 ? "0" : "") + m + "m";
        else if (m > 0)
            uptimeText = m + "m " + (s < 10 ? "0" : "") + s + "s";
        else
            uptimeText = s + "s";
    }

    function runCli(subcmd) {
        var cmd = cliBin + " " + subcmd;
        cliRunner.disconnectSource(cmd);
        cliRunner.connectSource(cmd);
    }

    function refreshStatus() {
        runCli("status");
    }

    function connectProfile(pid) {
        if (busy) return;
        var target = pid || activeProfileId || (profiles.length > 0 ? profiles[0].id : "");
        if (!target || !isSafeId(target)) {
            launchHelper("profiles");
            return;
        }
        busy = true;
        vpnStatus = "connecting";
        lastError = "";
        runCli("connect " + target);
    }

    function disconnectVpn() {
        if (busy) return;
        busy = true;
        runCli("disconnect");
    }

    function selectProfile(pid) {
        if (isSafeId(pid)) runCli("select " + pid);
    }

    function launchHelper(tab) {
        root.expanded = false;
        var safeTab = (tab === "logs") ? "logs" : "profiles";
        var cmd = "nohup " + helperBin + " --tab " + safeTab + " >/dev/null 2>&1 &";
        helperLauncher.disconnectSource(cmd);
        helperLauncher.connectSource(cmd);
    }

    Plasma5Support.DataSource {
        id: cliRunner
        engine: "executable"
        connectedSources: []

        onNewData: function(sourceName, data) {
            disconnectSource(sourceName);
            var stdout = (data["stdout"] || "").trim();
            var stderr = (data["stderr"] || "").trim();
            var isAction = (sourceName.indexOf(" connect") !== -1 || sourceName.indexOf(" disconnect") !== -1);
            if (isAction) root.busy = false;

            if (!stdout) {
                if (isAction) {
                    root.lastError = stderr || i18n("Failed to run gp-vpn-cli.");
                    root.refreshStatus();
                }
                return;
            }
            try {
                var parsed = JSON.parse(stdout);
                if (sourceName.indexOf(" revision") !== -1) {
                    if (parsed.ok && parsed.revision && parsed.revision !== root.lastRevision) {
                        root.lastRevision = parsed.revision;
                        root.refreshStatus();
                    }
                    return;
                }
                if (!parsed.ok) {
                    root.lastError = parsed.error || i18n("VPN command failed.");
                    if (isAction) root.refreshStatus();
                    return;
                }
                root.vpnStatus = parsed.status || "disconnected";
                root.gpclientInstalled = parsed.gpclientInstalled !== false;
                root.profileId = parsed.profileId || "";
                root.profileName = parsed.profileName || "";
                root.server = parsed.server || "";
                root.vpnIp = parsed.vpnIp || "";
                root.tunInterface = parsed.interface || "";
                root.splitTunnel = Boolean(parsed.splitTunnel);
                root.keepExistingConnections = parsed.keepExistingConnections !== false;
                root.connectedAt = parsed.connectedAt || 0;
                root.lastError = parsed.lastError || "";
                root.linkedGoogleAuth = parsed.linkedGoogleAuth || null;
                root.profiles = parsed.profiles || [];
                root.activeProfileId = parsed.activeProfileId || "";
                root.lastRevision = parsed.revision || root.lastRevision;
                root.updateUptime();
            } catch (e) {
                root.lastError = i18n("Invalid response from gp-vpn-cli.");
            }
        }
    }

    Plasma5Support.DataSource {
        id: helperLauncher
        engine: "executable"
        connectedSources: []
        onNewData: function(sourceName) { disconnectSource(sourceName); }
    }

    // Zero idle CPU: timers ONLY run while popup is expanded
    Timer {
        interval: 1000
        repeat: true
        running: root.expanded && root.vpnStatus === "connected"
        onTriggered: root.updateUptime()
    }

    Timer {
        interval: 2000
        repeat: true
        running: root.expanded || root.vpnStatus === "connecting"
        onTriggered: root.runCli("revision")
    }

    onExpandedChanged: {
        if (root.expanded) refreshStatus();
    }

    Component.onCompleted: {
        refreshStatus();
    }

    compactRepresentation: MouseArea {
        id: compactRoot
        readonly property bool isVertical: Plasmoid.formFactor === PlasmaCore.Types.Vertical
        readonly property int targetIconSize: 19
        readonly property int effectiveIconSize: isVertical
            ? Math.min(targetIconSize, Math.max(12, width - 4))
            : Math.min(targetIconSize, Math.max(12, height - 4))

        Layout.minimumWidth: isVertical ? -1 : (effectiveIconSize + Kirigami.Units.smallSpacing * 3)
        Layout.preferredWidth: isVertical ? -1 : Layout.minimumWidth
        Layout.maximumWidth: isVertical ? -1 : Layout.minimumWidth
        Layout.fillWidth: isVertical

        Layout.minimumHeight: isVertical ? (effectiveIconSize + Kirigami.Units.smallSpacing * 3) : -1
        Layout.preferredHeight: isVertical ? Layout.minimumHeight : -1
        Layout.maximumHeight: isVertical ? Layout.minimumHeight : -1
        Layout.fillHeight: !isVertical

        hoverEnabled: true
        acceptedButtons: Qt.LeftButton
        cursorShape: Qt.PointingHandCursor
        onClicked: root.expanded = !root.expanded

        Rectangle {
            anchors.fill: parent
            anchors.topMargin: compactRoot.isVertical ? 0 : 2
            anchors.bottomMargin: compactRoot.isVertical ? 0 : 2
            anchors.leftMargin: compactRoot.isVertical ? 2 : 0
            anchors.rightMargin: compactRoot.isVertical ? 2 : 0
            radius: Kirigami.Units.cornerRadius
            color: {
                if (root.expanded) {
                    return Qt.alpha(Kirigami.Theme.highlightColor, 0.18);
                }
                if (compactRoot.containsMouse) {
                    return Qt.alpha(Kirigami.Theme.textColor, 0.09);
                }
                return "transparent";
            }
            border.width: root.expanded ? 1 : 0
            border.color: Kirigami.Theme.highlightColor

            Behavior on color {
                ColorAnimation { duration: Kirigami.Units.shortDuration }
            }
        }

        Kirigami.Icon {
            anchors.centerIn: parent
            implicitWidth: compactRoot.effectiveIconSize
            implicitHeight: compactRoot.effectiveIconSize
            width: compactRoot.effectiveIconSize
            height: compactRoot.effectiveIconSize
            isMask: true
            active: compactRoot.containsMouse
            source: Qt.resolvedUrl(
                root.vpnStatus === "connected"
                    ? "../images/gp-connected-symbolic.svg"
                    : (root.vpnStatus === "connecting"
                        ? "../images/gp-connecting-symbolic.svg"
                        : "../images/gp-disconnected-symbolic.svg")
            )
            color: root.vpnStatus === "connected"
                ? Kirigami.Theme.positiveTextColor
                : (root.vpnStatus === "connecting"
                    ? Kirigami.Theme.neutralTextColor
                    : Kirigami.Theme.textColor)
        }
    }

    fullRepresentation: PlasmaExtras.Representation {
        Layout.preferredWidth: Kirigami.Units.gridUnit * 19
        Layout.preferredHeight: Kirigami.Units.gridUnit * 22
        Layout.minimumWidth: Kirigami.Units.gridUnit * 16
        Layout.minimumHeight: Kirigami.Units.gridUnit * 15
        collapseMarginsHint: true

        header: PlasmaExtras.PlasmoidHeading {
            contentItem: RowLayout {
                spacing: Kirigami.Units.smallSpacing * 1.5

                Kirigami.Icon {
                    implicitWidth: Kirigami.Units.iconSizes.smallMedium
                    implicitHeight: Kirigami.Units.iconSizes.smallMedium
                    isMask: true
                    source: Qt.resolvedUrl(
                        root.vpnStatus === "connected"
                            ? "../images/gp-connected-symbolic.svg"
                            : (root.vpnStatus === "connecting"
                                ? "../images/gp-connecting-symbolic.svg"
                                : "../images/gp-disconnected-symbolic.svg")
                    )
                    color: root.vpnStatus === "connected"
                        ? Kirigami.Theme.positiveTextColor
                        : (root.vpnStatus === "connecting"
                            ? Kirigami.Theme.neutralTextColor
                            : Kirigami.Theme.textColor)
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0
                    Kirigami.Heading {
                        level: 4
                        text: i18n("GlobalProtect VPN")
                    }
                    PlasmaComponents3.Label {
                        font: Kirigami.Theme.smallFont
                        opacity: 0.72
                        text: root.vpnStatus === "connected"
                            ? (root.vpnIp ? i18n("Connected · %1", root.vpnIp) : i18n("Connected"))
                            : (root.vpnStatus === "connecting" ? i18n("Connecting…") : i18n("Disconnected"))
                    }
                }

                PlasmaComponents3.ToolButton {
                    icon.name: "view-refresh"
                    PlasmaComponents3.ToolTip.text: i18n("Refresh status")
                    PlasmaComponents3.ToolTip.visible: hovered
                    onClicked: root.refreshStatus()
                }

                PlasmaComponents3.ToolButton {
                    icon.name: "configure"
                    PlasmaComponents3.ToolTip.text: i18n("Manage VPN profiles")
                    PlasmaComponents3.ToolTip.visible: hovered
                    onClicked: root.launchHelper("profiles")
                }
            }
        }

        contentItem: ColumnLayout {
            Layout.margins: Kirigami.Units.mediumSpacing
            spacing: Kirigami.Units.mediumSpacing

            // Error banner
            Kirigami.InlineMessage {
                Layout.fillWidth: true
                Layout.margins: Kirigami.Units.smallSpacing
                type: Kirigami.MessageType.Error
                visible: !root.gpclientInstalled || root.lastError !== ""
                text: !root.gpclientInstalled
                    ? i18n("gpclient is not installed. Install yuezk/GlobalProtect-openconnect first.")
                    : root.lastError
            }

            // Empty state when no profiles exist
            ColumnLayout {
                visible: root.profiles.length === 0
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.margins: Kirigami.Units.mediumSpacing
                spacing: Kirigami.Units.mediumSpacing

                Item { Layout.fillHeight: true }
                PlasmaExtras.PlaceholderMessage {
                    Layout.fillWidth: true
                    iconName: "network-vpn"
                    text: i18n("No VPN profiles yet")
                    explanation: i18n("Add your GlobalProtect portal, link a google-auth account for automatic 2FA, and optionally enable split-tunneling.")
                }
                PlasmaComponents3.Button {
                    Layout.fillWidth: true
                    text: i18n("Add VPN Profile…")
                    icon.name: "list-add"
                    highlighted: true
                    onClicked: root.launchHelper("profiles")
                }
                Item { Layout.fillHeight: true }
            }

            // Active status card + Connect/Disconnect button
            ColumnLayout {
                visible: root.profiles.length > 0
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.margins: Kirigami.Units.smallSpacing * 2
                spacing: Kirigami.Units.mediumSpacing

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: cardCol.implicitHeight + Kirigami.Units.mediumSpacing * 2
                    radius: Kirigami.Units.smallSpacing * 2
                    color: Qt.rgba(Kirigami.Theme.highlightColor.r, Kirigami.Theme.highlightColor.g, Kirigami.Theme.highlightColor.b, 0.08)
                    border.color: Qt.rgba(Kirigami.Theme.highlightColor.r, Kirigami.Theme.highlightColor.g, Kirigami.Theme.highlightColor.b, 0.22)
                    border.width: 1
                    implicitHeight: cardCol.implicitHeight + Kirigami.Units.mediumSpacing * 2

                    ColumnLayout {
                        id: cardCol
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.margins: Kirigami.Units.mediumSpacing
                        spacing: Kirigami.Units.smallSpacing

                        PlasmaComponents3.Label {
                            Layout.fillWidth: true
                            text: root.profileName || (root.profiles.length > 0 ? root.profiles[0].name : "")
                            textFormat: Text.PlainText
                            font.weight: Font.DemiBold
                            elide: Text.ElideRight
                        }

                        PlasmaComponents3.Label {
                            Layout.fillWidth: true
                            opacity: 0.72
                            font: Kirigami.Theme.smallFont
                            textFormat: Text.PlainText
                            elide: Text.ElideRight
                            text: {
                                var parts = [];
                                if (root.server) parts.push(root.server);
                                if (root.vpnStatus === "connected" && root.vpnIp)
                                    parts.push(root.vpnIp + (root.tunInterface ? " (" + root.tunInterface + ")" : ""));
                                if (root.uptimeText) parts.push(root.uptimeText);
                                return parts.join(" · ");
                            }
                        }

                        Flow {
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing

                            Rectangle {
                                visible: root.splitTunnel
                                radius: 9
                                color: Qt.rgba(Kirigami.Theme.positiveTextColor.r, Kirigami.Theme.positiveTextColor.g, Kirigami.Theme.positiveTextColor.b, 0.18)
                                width: splitLbl.implicitWidth + 14
                                height: splitLbl.implicitHeight + 6
                                PlasmaComponents3.Label {
                                    id: splitLbl
                                    anchors.centerIn: parent
                                    text: i18n("Split-Tunnel Active")
                                    textFormat: Text.PlainText
                                    color: Kirigami.Theme.positiveTextColor
                                    font: Kirigami.Theme.smallFont
                                }
                            }

                            Rectangle {
                                visible: !root.splitTunnel && root.keepExistingConnections
                                radius: 9
                                color: Qt.rgba(Kirigami.Theme.positiveTextColor.r, Kirigami.Theme.positiveTextColor.g, Kirigami.Theme.positiveTextColor.b, 0.14)
                                width: keepLbl.implicitWidth + 14
                                height: keepLbl.implicitHeight + 6
                                PlasmaComponents3.Label {
                                    id: keepLbl
                                    anchors.centerIn: parent
                                    text: i18n("SSH Keep-Alive")
                                    textFormat: Text.PlainText
                                    color: Kirigami.Theme.positiveTextColor
                                    font: Kirigami.Theme.smallFont
                                }
                            }

                            Rectangle {
                                visible: root.linkedGoogleAuth !== null
                                radius: 9
                                color: Qt.rgba(Kirigami.Theme.highlightColor.r, Kirigami.Theme.highlightColor.g, Kirigami.Theme.highlightColor.b, 0.18)
                                width: gauthLbl.implicitWidth + 14
                                height: gauthLbl.implicitHeight + 6
                                PlasmaComponents3.Label {
                                    id: gauthLbl
                                    anchors.centerIn: parent
                                    text: root.linkedGoogleAuth ? i18n("2FA Auto: %1", root.linkedGoogleAuth.label) : ""
                                    textFormat: Text.PlainText
                                    color: Kirigami.Theme.highlightColor
                                    font: Kirigami.Theme.smallFont
                                }
                            }
                        }

                        PlasmaComponents3.Button {
                            Layout.fillWidth: true
                            Layout.topMargin: Kirigami.Units.smallSpacing
                            enabled: root.gpclientInstalled && !root.busy
                            highlighted: root.vpnStatus === "disconnected"
                            icon.name: root.vpnStatus === "connected" ? "network-disconnect" : "network-connect"
                            text: {
                                if (root.busy) return i18n("Working…");
                                if (root.vpnStatus === "connected") return i18n("Disconnect");
                                if (root.vpnStatus === "connecting") return i18n("Cancel Connection");
                                return i18n("Connect");
                            }
                            onClicked: {
                                if (root.vpnStatus === "connected" || root.vpnStatus === "connecting")
                                    root.disconnectVpn();
                                else
                                    root.connectProfile(root.activeProfileId);
                            }
                        }
                    }
                }

                // Profile switcher (shown when 2+ profiles exist)
                PlasmaComponents3.Label {
                    visible: root.profiles.length > 1
                    text: i18n("PROFILES")
                    font: Kirigami.Theme.smallFont
                    opacity: 0.65
                }

                PlasmaComponents3.ScrollView {
                    visible: root.profiles.length > 1
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    contentWidth: availableWidth

                    ListView {
                        model: root.profiles
                        spacing: 2
                        clip: true

                        delegate: PlasmaComponents3.ItemDelegate {
                            required property var modelData
                            width: ListView.view ? ListView.view.width : 260
                            readonly property bool isCurrent: modelData.id === (root.profileId || root.activeProfileId)
                            highlighted: isCurrent
                            icon.name: isCurrent ? "checkmark" : "network-vpn"
                            text: modelData.name + "  (" + modelData.server + ")"
                            onClicked: {
                                if (root.vpnStatus === "disconnected")
                                    root.selectProfile(modelData.id);
                                else if (!isCurrent)
                                    root.connectProfile(modelData.id);
                            }
                        }
                    }
                }

                Item {
                    visible: root.profiles.length <= 1
                    Layout.fillHeight: true
                }
            }
        }

        footer: PlasmaExtras.PlasmoidHeading {
            position: PlasmaExtras.PlasmoidHeading.Footer
            contentItem: RowLayout {
                spacing: Kirigami.Units.smallSpacing

                PlasmaComponents3.Button {
                    text: i18n("Profiles")
                    icon.name: "document-edit"
                    onClicked: root.launchHelper("profiles")
                }

                PlasmaComponents3.Button {
                    text: i18n("Logs")
                    icon.name: "utilities-terminal"
                    onClicked: root.launchHelper("logs")
                }

                Item { Layout.fillWidth: true }
            }
        }
    }
}
