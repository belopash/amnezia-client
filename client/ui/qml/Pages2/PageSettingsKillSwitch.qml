import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import PageEnum 1.0
import Style 1.0

import "./"
import "../Controls2"
import "../Controls2/TextTypes"
import "../Config"

PageType {
    id: root

    property bool settingsChanged: false

    Component.onDestruction: {
        if (root.settingsChanged && ConnectionController.isConnected) {
            PageController.showNotificationMessage(qsTr("Reconnecting to apply settings..."))
            ConnectionController.reconnectIfConnected()
        }
    }

    FlickableType {
        id: flickable

        anchors.top: parent.top

        contentHeight: content.implicitHeight

        ColumnLayout {
            id: content

            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right

            spacing: 0

            NavigationBarType {
                id: navigationBar

                Layout.fillWidth: true

                title: qsTr("KillSwitch")
            }

            ColumnLayout {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                spacing: 8

                ListItemType {
                    Layout.fillWidth: true

                    visible: GC.isDesktop()
                    enabled: true

                    text: qsTr("KillSwitch")

                    onClicked: {
                        killSwitchSwitch.toggle()
                        killSwitchSwitch.toggled()
                    }

                    SwitchType {
                        id: killSwitchSwitch

                        focusPolicy: Qt.NoFocus

                        checked: SettingsController.isKillSwitchEnabled

                        onToggled: {
                            if (SettingsController.isKillSwitchEnabled !== checked) {
                                SettingsController.isKillSwitchEnabled = checked
                                root.settingsChanged = true
                            }
                        }
                    }
                }

                BodyTextType {
                    Layout.fillWidth: true

                    text: qsTr("Enable to ensure network traffic goes through a secure VPN tunnel, preventing accidental exposure of your IP and DNS queries if the connection drops")
                    color: AmneziaStyle.color.textSecondary
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                Layout.topMargin: 24
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 24 + PageController.safeAreaBottomMargin

                spacing: 24

                ColumnLayout {
                    Layout.fillWidth: true

                    spacing: 0

                    RadioItemType {
                        id: softKillSwitch

                        Layout.fillWidth: true

                        enabled: SettingsController.isKillSwitchEnabled
                        checked: !SettingsController.strictKillSwitchEnabled

                        text: qsTr("Soft KillSwitch")
                        subtitle: qsTr("Internet access is blocked if the VPN disconnects unexpectedly")

                        onClicked: function() {
                            if (SettingsController.strictKillSwitchEnabled) {
                                SettingsController.strictKillSwitchEnabled = false
                                root.settingsChanged = true
                            }
                        }
                    }

                    RadioItemType {
                        id: strictKillSwitch

                        Layout.fillWidth: true

                        visible: false
                        enabled: false
                        checked: SettingsController.strictKillSwitchEnabled

                        text: qsTr("Strict KillSwitch")
                        subtitle: qsTr("Internet connection is blocked even when VPN is turned off manually or hasn't started")

                        onClicked: function() {
                            var headerText = qsTr("Just a little heads-up")
                            var descriptionText = qsTr("If the VPN disconnects or drops while Strict KillSwitch is enabled, internet access will be blocked. To restore access, reconnect VPN or disable/change the KillSwitch.")
                            var yesButtonText = qsTr("Continue")
                            var noButtonText = qsTr("Cancel")

                            var yesButtonFunction = function() {
                                SettingsController.strictKillSwitchEnabled = true
                            }
                            var noButtonFunction = function() {
                            }

                            Dialogs.askQuestion(headerText, descriptionText, yesButtonText, noButtonText, yesButtonFunction, noButtonFunction)
                        }
                    }
                }

                ListItemType {
                    id: dnsExceptionsButton

                    Layout.fillWidth: true

                    showSeparator: false
                    text: qsTr("DNS Exceptions")
                    subtitle: qsTr("DNS servers listed here will remain accessible when KillSwitch is active.")
                    trailingIconSource: "qrc:/images/controls/chevron-right.svg"

                    onClicked: {
                        PageController.goToPage(PageEnum.PageSettingsKillSwitchExceptions)
                    }
                }
            }
        }
    }
}
