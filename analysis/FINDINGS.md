# Shadow keep-alive — REA findings (static, string-level)

Source: `rea inspect-file-strings --detail complete`, paged at 8 MiB windows (REA caps a window at 32768 strings). A hit is a CANDIDATE only — function-level confirmation needs the Ghidra decomp phase.

## String hits by evidence file (17 files)

| file | hits |
|---|---:|
| source_Blade_Group_ShadowManager_ShadowManager-off0.json | 194 |
| source_Blade_Group_ShadowProcessator_ShadowProcessator-off0.json | 183 |
| source_Blade_Group_ShadowSvsManager_ShadowSvsManager-off0.json | 46 |
| source_ShadowPCDisplay-off0.json | 66 |
| source_Shadow_PC-off0.json | 3 |
| source_Shadow_PC-off112000000.json | 5 |
| source_Shadow_PC-off120000000.json | 1 |
| source_Shadow_PC-off184000000.json | 8 |
| source_Shadow_PC-off24000000.json | 8 |
| source_Shadow_PC-off32000000.json | 3 |
| source_Shadow_PC-off40000000.json | 4 |
| source_Shadow_PC-off48000000.json | 2 |
| source_Shadow_PC-off56000000.json | 2 |
| source_Shadow_PC-off8000000.json | 2 |
| source_Shadow_PC-off80000000.json | 1 |
| source_Streaming_Only_Core_ShadowStreamer-off0.json | 4 |
| source_Streaming_Only_Core_ShadowStreamer-off8000000.json | 1202 |

## Sample hits (offset: value)

- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @446453: <OnSessionChange>b__24_0
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @447225: <GpuMaximumPowerByFactor>b__9_0
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @447573: <GetNoShutdownReason>b__0
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @452990: INVALID_SESSION_ID
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @453116: SessionID
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @454243: WTS_SESSION_INFO
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @454457: PMLOG_ASIC_POWER
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @454474: PMLOG_SOC_POWER
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @454490: PMLOG_CPU_POWER
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @454506: PMLOG_GFX_POWER
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @455087: PMLOG_SMART_POWERSHIFT_CPU
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @455114: PMLOG_SMART_POWERSHIFT_DGPU
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @455627: sessionUniqueId_
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @455688: sessionId_
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @456298: sessionFallback_
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @457087: validPowerArguments_
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @457268: requestPowerArgument_
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @457411: BuildPingRequest_
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @458979: get_SessionUniqueId
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @458999: set_SessionUniqueId
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @459148: get_SessionId
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @459162: set_SessionId
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @459176: WTSGetActiveConsoleSessionId
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @459205: GetActiveSessionId
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @459770: add_SessionEnded
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @459787: remove_SessionEnded
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @459807: OnSessionEnded
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @462012: WTSDisconnected
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @462028: clientDisconnected
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @462732: BitlockerSuspendMessageReceived
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @463050: IsShutdownPossibleMessageReceived
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @465722: <NoShutdownReason>k__BackingField
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @466294: <OperationTimeoutMs>k__BackingField
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @466837: BitlockerSuspend
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @466890: timeoutSecond
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @467736: GpuMaximumPowerByFactorNullDevice
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @469278: OnSessionChange
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @469714: CheckIfShutdownPossible
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @469738: IsShutdownPossible
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @469764: WTSIdle
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @469772: StartBootTaskIfIdle
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @472605: RestoreDefaultPowerPlanDone
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @476903: Poweroff
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @477128: get_Ping
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @477137: set_Ping
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @477643: get_Grouping
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @477656: set_Grouping
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @479000: get_SessionFallback
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @479020: set_SessionFallback
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @480317: SetSystemKeyboardLayoutPowerShell
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @481317: RestoreDefaultPowerPlan
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @481490: GetSessionUserToken
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @481921: get_UpdateSession
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @481939: set_UpdateSession
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @481957: get_RegisterSession
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @481977: set_RegisterSession
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @481997: get_UnregisterSession
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @482019: set_UnregisterSession
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @483587: TimeoutException
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @483620: SessionChangeDescription
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @484174: SessionChangeReason
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @484300: get_NoShutdownReason
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @484321: set_NoShutdownReason
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @484342: GetNoShutdownReason
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @484362: noShutdownReason
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @484566: OnShutdown
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @484577: set_CanShutdown
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @484728: IsShutdownPossibleNo
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @485067: ppSessionInfo
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @486048: SessionUniqueIdFieldNumber
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @486105: SessionIdFieldNumber
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @486840: PingFieldNumber
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @487086: SessionFallbackFieldNumber
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @487376: UpdateSessionFieldNumber
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @487401: RegisterSessionFieldNumber
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @487428: UnregisterSessionFieldNumber
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @490670: SessionEndedEventHandler
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @493242: RestoreDefaultPowerPlanError
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @493650: GpuMaximumPowerByFactorError
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @494301: kRTX5000PowerReductionFactor
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @494330: powerReductionFactor
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @494351: GpuMaximumPowerByFactor
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @494857: get_OperationTimeoutMs
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @494880: set_OperationTimeoutMs
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @494903: timeoutMs
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @495461: IsShutdownPossibleYes
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @497546: SessionEndedEventArgs
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @498136: WTSEnumerateSessions
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @498693: SessionEndReasons
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @499547: GpuMaximumPowerByFactorSuccess
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @502983: BladeComponent
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @503309: set_CanHandleSessionChangeEvent
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @504627: PingRequest
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @504901: set_Timeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @504913: set_SendTimeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @504929: set_ReceiveTimeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @504948: TryRunWithTimeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @504966: ErrorOblivionTimeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @504987: k5sTimeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @504998: kDefaultLicenseOpsTimeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @505024: kDefaultTimeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @505040: WebClientTimeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @505057: timeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @548206: RegisterSession
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @548238: UnregisterSession
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @548338: UpdateSession
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @548806: SessionId
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @549000: SessionUniqueId
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @552038: SessionFallback
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @553416: Bitlocker suspend: invalid request '
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @553532: suspended
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @553552: Failed to iterate bitlocker drives for suspend: 
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @560014: {0}{1}/power/3|GPU Package|Power
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @562911: power.draw
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @563445: power.min_limit
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @563477: power.max_limit
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @563510: " not supported by this nvidia-smi version, unable to set power limit
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @563650: timeout
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @564072: {0}{1}/power/0|GPU Package|Power
- `source_Blade_Group_ShadowManager_ShadowManager-off0.json` @564854: {0} get power limit error: {1}

(1734 total hits, first 120 shown)


## Decomp hits

- none yet (decompile phase not run / no .c yet)
