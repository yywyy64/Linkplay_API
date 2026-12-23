# Linkplay A98 / A31 Device API Inventory

Analysis targets: `system/workdir/bin/boa` (HTTP entry point), `system/workdir/bin/rootApp` (main command dispatcher)

## 1. Entry Points

| Entry point | Description |
| --- | --- |
| `https://<device-IP>/httpapi.asp?command=<cmd>` | Main entry point. When `securemode=1`, port 443 is served by stunnel with mutual TLS; a client certificate is required (`a98_api.py`) |
| `http://<device-IP>/httpapi.asp?command=<cmd>` | Plaintext port 80, boa listens on 80 (`/etc/boa/boa.conf`). When `securemode=1` this port may be restricted by firewall/device policy — prefer 443 |
| `http://<device-IP>/goform/getMvKillProcess` | boa-local special endpoint (kills the upgrade process together with the `BurningImage` state) |
| UPnP / AirPlay / Spotify / BLE, etc. | Provided by a01controller / airplayd / btserver, etc.; not part of the httpapi command table |

**The most useful command is ==adb_shell_enable:1==，It can open the ADB.[Only up 4.1.xxxxx]**

Notes:

- The command format is generally either `command_name` or `command_name:parameter` (commands with a colon take their argument appended after the colon)[Like `adb_shell_enable:1`].
- boa intercepts and handles a few commands itself: `heart_tick`, `multiroom:SlaveVolume:`, `multiroom:SlaveMute:`, `multiroom:SlaveChannel:`, `getMvRomBurnPrecent` (some return JSON directly); everything else is forwarded to rootApp.
- The `getStatusEx` response shows `firmware: Linkplay.4.x.xxxxx.xx`, `project:Example`, `securemode: 1`, `uart_pass_port: 8899`, `communication_port: 8819`.
    The uart_pass_port Used by DebugTool.

## 2. rootApp Command Categories (grouped from the binary string table)

### 2.1 Device Information / Status

`getStatusEx`, `getVersionEx`, `getDebugInfo`, `getDeviceInfo`, `getBatteryInfo`, `getPowerStatus`, `getsyslog`, `get_SN`, `factory_SN`, `getShutdown`, `getExShutdown`, `gettouch`, `ReadMicArrayNumber`, `getFactoryHobotID`, `getCxdishPrecent`, `getAsrStatus`, `clearAsrStatus`, `getBTSourceList`, `getAlexaTemplateInfo`, `getAvsDevInfo`, `getAlexaProfile`, `alexaGetLanguage`, `isAlexaLogin`, `getApcliNetwork`, `GetWifiInfoNaver`, `GetCurrentWirelessConnectEx`, `wlanGetConnectState`, `getPlayerStatus`, `getbtstatus`, `getbtpairstatus`, `getbthistory`, `getbtdiscoveryresult`, `getMvRemoteUpdateStatus`, `getMvRomDownloadStatus`, `getMvRomDownloadV2Status`, `getMvRomBurnPrecent`, `getMvRemoteUpdateStartCheck`, `getMvRemoteSilenceUpdateTime`

### 2.2 Device Settings / Power / LED

`setDeviceName`, `setHexDeviceName`, `setGroupName`, `cleanGroupName`, `setLanguage`, `setCCode`, `restoreToDefault`, `reboot`, `poweroff`, `setShutdown`, `powertostandby`, `LEDRGB`, `StopLEDTest`, `SetPAGpio:`, `setTimezone:`, `timeSync`, `setAirplayPassword`, `setAlarmClock:`, `setAlarmClockEx:`, `getAlarmClock:`, `getNextAlarm`, `alarmStop`, `alarmSnooze`, `alarmDel:`, `alarmControl:`, `alarmSetSnoozeCount:`

### 2.3 Playback Control

`setPlayerCmd` (`setPlayerCmd:play/pause/stop/next/prev/...`, with special values `setPlayerCmd:++slave_vol`, `--slave_vol`, `Vol++`, `Vol--`), `getPlayerStatus`, `PlaybackTestStart`, `PlaybackTestStop`

### 2.4 Network / WiFi

`wlanGetApListEx`, `GetCurChannelWifiList`, `wlanConnectApEx`, `wlanConnectApExAES`, `wlanConnectHideApEx`, `wlanConnectHideApExAES`, `wlanStaticIpConnectApEx`, `setSoftAp`, `setWifiAPInfo`, `wpsclientmode`, `wpscannel`, `wpscancel`, `setApcliNetwork`, `getApcliNetwork`, `setSprintNetworkState`

### 2.5 Bluetooth

`setBTMode`, `setBTSourceInfo`, `setBTplay`, `setBTstop`, `setBTenable`, `startbtdiscovery`, `getbtdiscoveryresult`, `clearbtdiscoveryresult`, `startbtserver:`, `stopbtserver:`, `btavkenterpair`, `btconnectrequest:`, `btsecbond:`, `connectbta2dpsynk:`, `connectbta2dpsource:`, `disconnectbta2dpsynk:`, `btdisconnectall`, `setaudiopath:`, `delbthistory:`, `cleanbthistory`, `btnotify`, `EnableBleDataDump:`

### 2.6 Voice / Alexa / Prompt Tones (debug-oriented)

`talkstart`, `talkstop`, `talkwakeup`, `talkset`, `talkdump`, `talkAsrOn`, `talkAsrOff`, `talkTriggerTest`, `talkTriggerMisTest`, `talkgetMicBoost`, `talksetDSPSerialGet`, `alertget`, `sTTS`, `asrdump:`, `change_record_path:`, `recordFileStart`, `recordFileStop`, `hobotStartCAP:`, `hobotStopCAP:`, `alexaLogOut`, `alexaSetLanguage:`, `alexaLocalUpdate:%s`, `alexaEndPoint:`, `setTokenParams:`, `setAmazonAccessToken:`, `setTVSAccessToken:`, `SetMrmExtraDelay`, `GetMrmExtraDelay`, `SetMrmKPIAudioParams`, `GetMrmKPIAudioParams`, `setMrmLogLevel:`

### 2.7 Upgrade / Remote Update

`NotifyUpgradeType:`, `getMvRemoteUpdateStatus`, `ForceCheckUpdate`, `getMvRemoteUpdateStart`, `getMvRemoteUpdateCancel`, `SetUpdateServer:`, `PauseDownload`, `ShutdownAfterRestore`, `notify_burning_ok`, `setMvRemoteSilenceUpdateWaitIdle`, `setMvRemoteSilenceUpdateDelay`, `setMvRemoteSilenceUpdateTime`, `StartRebootTime:`, `StopRebootTime`

### 2.8 Factory / Test / Hidden Debug

`factory_nvram_get:`, `factory_nvram_set:`, `factory_test_all:`, `factory_test_enable:`, `factory_test_disable`, `factory_test_get_result`, `amlogicEfuseChipIdRead`, `amlogicEfuseChipIdWrite`, `amlogicUSBFactoryTest`, `amlogicCXFactoryTest`, `setRFTest`, `setCPUTest`, `USB_gadget`, `amlogic_usbgadget`, `recordTest:`, `recordAsrTest:`, `key_id_press:`, `MCUKey:`, `smokeTest`, `factory_iperf_restart`, `spotify_debugprint:`, `verboseMcuLog`, `DumpSndCtrl`, `BTSkewEnable`, `BTSkewDisable`, `EnableTelnetd:`, `setFactoryHobotID:`, `getFactoryHobotID`, `startRecordServer`, `stopRecordServer`

### 2.9 AirPlay / Multiroom

`AirplayBuffer`, `AirplaySwitchIn`, `AirplaySwitchOut`, `AirplayGet`, `stopAirplay`, `multiroom:getSlaveList`, `multiroom:SlaveVolume:`, `multiroom:SlaveMute:`, `multiroom:SlaveChannel:`

## 3. Usage Examples

```bash
# Status
python a98_api.py getStatusEx
python a98_api.py getPlayerStatus
python a98_api.py getsyslog

# Other commands are sent as-is
python a98_api.py "setPlayerCmd:play"
python a98_api.py "factory_nvram_get:Board_id"
```
```
Usage:
    python a98_api.py getStatusEx
    python a98_api.py adb_shell_enable:1                 # enable USB RNDIS + adbd
    python a98_api.py EnableTelnetd:
    python a98_api.py getsyslog
    python a98_api.py adb telnet status syslog           # aliases
    python a98_api.py --host 10.10.10.254 status         # specify device IP
    python a98_api.py --cert old status                  # use the old certificate
    python a98_api.py --shell                            # interactive mode (one command per line)
    python a98_api.py --raw status                       # also print response headers
    python a98_api.py --http --port 80 status            # plaintext port 80 (when securemode=0)
    python a98_api.py --full getsyslog                   # do not truncate output
```
