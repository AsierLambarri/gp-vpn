import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCM

KCM.SimpleKCM {
    id: configPage
    property alias cfg_showIpInTooltip: showIpCheck.checked

    Kirigami.FormLayout {
        QQC2.CheckBox {
            id: showIpCheck
            Kirigami.FormData.label: i18n("Tooltip:")
            text: i18n("Show assigned VPN IP address in panel tooltip")
        }

        Kirigami.Separator {
            Kirigami.FormData.isSection: true
            Kirigami.FormData.label: i18n("Profiles, 2FA & Split-Tunnel")
        }

        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            opacity: 0.78
            text: i18n("Open the GlobalProtect VPN popup and click Profiles to configure servers, link a google-auth 2FA account, and enable split-tunneling so non-VPN connections stay uninterrupted on disconnect.")
        }
    }
}
