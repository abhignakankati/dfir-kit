"""Official Microsoft Windows Event ID catalog for multi-channel EVTX triage.

Covers Security Auditing, System, Application, PowerShell, TaskScheduler,
Windows Defender, WMI-Activity, TerminalServices/RDP, OpenSSH, BITS,
AppLocker, CodeIntegrity, Windows Firewall, and Sysmon event definitions.
"""

# Format: event_id -> (title, category, default_severity, noisy_cap)
# noisy_cap=True means high-volume routine events are capped per file with a summary entry.
OFFICIAL_EVENT_CATALOG = {
    # --- Security Auditing: Logon, Logoff & Authentication ---
    4608: ("Windows is starting up", "system_lifecycle", "Informational", True),
    4609: ("Windows is shutting down", "system_lifecycle", "Informational", True),
    4616: ("System time was changed", "tampering_indicator", "Medium", False),
    4624: ("An account was successfully logged on", "authentication", "Informational", True),
    4625: ("Failed logon", "authentication", "Medium", True),
    4634: ("An account was logged off", "authentication", "Informational", True),
    4647: ("User initiated logoff", "authentication", "Informational", True),
    4648: ("Logon attempted using explicit credentials", "lateral_movement", "Medium", True),
    4672: ("Special privileges assigned to new logon", "privilege", "Informational", True),
    4673: ("A privileged service was called", "privilege", "Informational", True),
    4768: ("Kerberos authentication ticket (TGT) requested", "authentication", "Informational", True),
    4769: ("Kerberos service ticket requested", "authentication", "Informational", True),
    4770: ("Kerberos service ticket renewed", "authentication", "Informational", True),
    4771: ("Kerberos pre-authentication failed", "authentication", "Medium", True),
    4776: ("Domain controller attempted to validate credentials (NTLM)", "authentication", "Informational", True),
    4778: ("Session reconnected to a Window Station", "rdp_session", "Low", True),
    4779: ("Session disconnected from a Window Station", "rdp_session", "Informational", True),
    4825: ("User denied access to Remote Desktop", "rdp_session", "Medium", True),

    # --- Security Auditing: Account & Group Management ---
    4720: ("User account created", "account_management", "High", False),
    4722: ("User account enabled", "account_management", "Medium", False),
    4723: ("Attempt made to change an account's password", "account_management", "Low", True),
    4724: ("Password reset attempt", "account_management", "Medium", False),
    4725: ("User account disabled", "account_management", "Low", False),
    4726: ("User account deleted", "account_management", "Medium", False),
    4728: ("Member added to security-enabled global group", "account_management", "High", False),
    4729: ("Member removed from security-enabled global group", "account_management", "Medium", False),
    4732: ("Member added to security-enabled local group", "account_management", "Medium", False),
    4733: ("Member removed from security-enabled local group", "account_management", "Low", False),
    4735: ("Security-enabled local group changed", "account_management", "Medium", False),
    4738: ("User account changed", "account_management", "Low", True),
    4740: ("User account locked out", "authentication", "Medium", False),
    4756: ("Member added to security-enabled universal group", "account_management", "High", False),
    4757: ("Member removed from security-enabled universal group", "account_management", "Medium", False),
    4798: ("User's local group membership enumerated", "discovery", "Informational", True),
    4799: ("Security-enabled local group membership enumerated", "discovery", "Informational", True),

    # --- Security Auditing: Process, Service, Task, Registry & Policy ---
    4657: ("Registry value modified", "registry", "Low", True),
    4663: ("Attempt made to access an object", "object_access", "Informational", True),
    4670: ("Permissions on an object were changed", "object_access", "Medium", True),
    4688: ("Process created", "execution", "Low", True),
    4689: ("Process exited", "execution", "Informational", True),
    4697: ("New service installed", "persistence", "Low", False),
    4698: ("Scheduled task created", "persistence", "Medium", False),
    4699: ("Scheduled task deleted", "persistence", "Medium", False),
    4700: ("Scheduled task enabled", "persistence", "Medium", False),
    4701: ("Scheduled task disabled", "persistence", "Low", False),
    4702: ("Scheduled task updated", "persistence", "Medium", False),
    4719: ("System audit policy was changed", "defense_evasion", "High", False),
    4902: ("Per-user audit policy table created", "defense_evasion", "Low", True),
    4904: ("Attempt made to register a security event source", "defense_evasion", "Medium", False),
    4905: ("Attempt made to unregister a security event source", "defense_evasion", "Medium", False),
    4907: ("Auditing settings on object were changed", "defense_evasion", "Medium", True),

    # --- Security Auditing: Firewall, Shares & Filtering Platform ---
    4946: ("Windows Firewall exception list rule added", "firewall", "Medium", False),
    4947: ("Windows Firewall exception list rule modified", "firewall", "Medium", False),
    4948: ("Windows Firewall exception list rule deleted", "firewall", "Medium", False),
    4950: ("Windows Firewall setting changed", "firewall", "Medium", False),
    5024: ("Windows Firewall service started", "firewall", "Informational", True),
    5025: ("Windows Firewall service stopped", "defense_evasion", "High", False),
    5031: ("Windows Firewall blocked an application from accepting connections", "firewall", "Low", True),
    5140: ("Network share object accessed", "lateral_movement", "Informational", True),
    5142: ("Network share object added", "lateral_movement", "Medium", False),
    5144: ("Network share object deleted", "lateral_movement", "Low", False),
    5145: ("Network share object checked for access", "lateral_movement", "Informational", True),
    5156: ("Windows Filtering Platform permitted a connection", "network", "Informational", True),
    5157: ("Windows Filtering Platform blocked a connection", "network", "Informational", True),

    # --- Security & Eventlog Integrity / Tampering ---
    1100: ("Event logging service has shut down", "defense_evasion", "High", False),
    1102: ("Audit log cleared", "defense_evasion", "Critical", False),
    1104: ("Security log is now full", "defense_evasion", "High", False),
    104: ("Event log cleared", "defense_evasion", "Critical", False),

    # --- System Log (Services, Shutdowns, Drivers, DCOM, Errors) ---
    1074: ("System restart or shutdown initiated", "system_lifecycle", "Informational", True),
    2042: ("Network/Windows Update replication or transport error", "system_error", "Low", True),
    6005: ("Event log service was started", "system_lifecycle", "Informational", True),
    6006: ("Event log service was stopped", "system_lifecycle", "Informational", True),
    6008: ("Previous system shutdown was unexpected", "system_error", "Medium", True),
    6009: ("Operating system version detected at startup", "system_lifecycle", "Informational", True),
    7000: ("Service failed to start", "system_error", "Low", True),
    7001: ("Service depends on another service that failed to start", "system_error", "Low", True),
    7009: ("Timeout waiting for service connection", "system_error", "Low", True),
    7022: ("Service hung on starting", "system_error", "Low", True),
    7023: ("Service terminated with an error", "system_error", "Low", True),
    7024: ("Service terminated with a service-specific error", "system_error", "Low", True),
    7026: ("Boot-start or system-start driver failed to load", "system_error", "Medium", True),
    7031: ("Service terminated unexpectedly", "system_error", "Low", True),
    7034: ("Service terminated unexpectedly (no recovery)", "system_error", "Low", True),
    7036: ("Service entered running or stopped state", "service_state", "Informational", True),
    7040: ("Service start type changed", "persistence", "Medium", False),
    7045: ("New service installed", "persistence", "Low", False),
    10016: ("DistributedCOM application-specific permission warning", "system_warning", "Informational", True),

    # --- Application Log ---
    1000: ("Application error / crash", "application_error", "Low", True),
    1001: ("Windows Error Reporting fault bucket", "application_error", "Informational", True),
    1002: ("Application hang", "application_error", "Low", True),
    1026: (".NET Runtime unhandled exception", "application_error", "Low", True),
    11707: ("Application installation completed (MsiInstaller)", "application", "Informational", True),
    11724: ("Application removal completed (MsiInstaller)", "application", "Informational", True),

    # --- PowerShell (Windows PowerShell & PowerShell/Operational) ---
    400: ("PowerShell engine lifecycle started", "execution", "Informational", True),
    403: ("PowerShell engine lifecycle stopped", "execution", "Informational", True),
    600: ("PowerShell provider started", "execution", "Informational", True),
    4103: ("PowerShell module/pipeline execution", "execution", "Informational", True),
    4104: ("PowerShell script block", "execution", "Medium", True),
    4105: ("PowerShell script block command start", "execution", "Informational", True),
    4106: ("PowerShell script block command stop", "execution", "Informational", True),

    # --- TaskScheduler/Operational ---
    106: ("Scheduled task registered (TaskScheduler)", "persistence", "Medium", False),
    140: ("Scheduled task registration updated", "persistence", "Medium", False),
    141: ("Scheduled task registration deleted", "persistence", "Low", False),
    200: ("Scheduled task action started", "execution", "Informational", True),
    201: ("Scheduled task action completed", "execution", "Informational", True),

    # --- Windows Defender/Operational ---
    1006: ("Windows Defender detected malware or unwanted software", "malware", "High", False),
    1007: ("Windows Defender took action against malware", "malware", "Medium", False),
    1008: ("Windows Defender failed to take action against malware", "malware", "Critical", False),
    1013: ("Windows Defender detection history deleted", "defense_evasion", "High", False),
    1116: ("Windows Defender detected malware (realtime/scan)", "malware", "High", False),
    1117: ("Windows Defender took action to protect against malware", "malware", "Medium", False),
    1118: ("Windows Defender remediation action non-critical failure", "malware", "High", False),
    1119: ("Windows Defender critical failure taking action on malware", "malware", "Critical", False),
    5000: ("Windows Defender Real-time Protection enabled", "defender", "Informational", True),
    5001: ("Windows Defender Real-time Protection disabled", "defense_evasion", "High", False),
    5004: ("Windows Defender Real-time Protection configuration changed", "defender", "Medium", False),
    5007: ("Windows Defender configuration changed", "defense_evasion", "Medium", False),
    5010: ("Windows Defender scanning for malware disabled", "defense_evasion", "High", False),
    5012: ("Windows Defender scanning for viruses disabled", "defense_evasion", "High", False),

    # --- WMI-Activity/Operational ---
    5857: ("WMI provider started", "wmi", "Informational", True),
    5858: ("WMI operation error", "wmi", "Informational", True),
    5859: ("WMI event filter bound", "persistence", "Medium", False),
    5860: ("Temporary WMI event consumer registered", "wmi", "Low", True),
    5861: ("Permanent WMI event consumer binding registered", "persistence", "High", False),

    # --- TerminalServices / RDP & OpenSSH ---
    21: ("Remote Desktop Services: session logon succeeded", "rdp_session", "Low", True),
    22: ("Remote Desktop Services: shell start notification", "rdp_session", "Informational", True),
    24: ("Remote Desktop Services: session disconnected", "rdp_session", "Informational", True),
    25: ("Remote Desktop Services: session reconnection succeeded", "rdp_session", "Low", True),
    1149: ("Remote Desktop Services: user authentication succeeded", "rdp_session", "Low", True),

    # --- BITS Client ---
    3: ("BITS service created a new transfer job", "download", "Low", True),
    4: ("BITS transfer job completed", "download", "Low", True),
    59: ("BITS started transferring data", "download", "Low", True),
    60: ("BITS stopped transferring data", "download", "Informational", True),
    61: ("BITS transfer job error", "download", "Low", True),

    # --- AppLocker & CodeIntegrity ---
    8002: ("AppLocker allowed EXE/DLL execution", "execution", "Informational", True),
    8003: ("AppLocker would have prevented EXE/DLL (audit)", "execution", "Medium", True),
    8004: ("AppLocker prevented EXE/DLL execution", "execution", "High", False),
    8005: ("AppLocker allowed script/MSI execution", "execution", "Informational", True),
    8006: ("AppLocker would have prevented script/MSI (audit)", "execution", "Medium", True),
    8007: ("AppLocker prevented script/MSI execution", "execution", "High", False),
    3001: ("Code Integrity could not verify image hash", "integrity", "Medium", False),
    3002: ("Code Integrity: invalid page hash", "integrity", "Medium", False),
    3004: ("Code Integrity: driver without valid signature", "integrity", "High", False),
    3033: ("Code Integrity blocked binary loading", "integrity", "High", False),
    3076: ("Code Integrity policy audit mode block", "integrity", "Medium", True),
    3077: ("Code Integrity policy enforced block", "integrity", "High", False),
}

# Sysmon Event IDs (checked specifically when Channel/Provider is Sysmon)
SYSMON_EVENT_CATALOG = {
    1: ("Sysmon: Process creation", "execution", "Informational", True),
    2: ("Sysmon: Process changed a file creation time (Timestomping)", "defense_evasion", "High", False),
    3: ("Sysmon: Network connection detected", "network", "Informational", True),
    4: ("Sysmon: Service state changed", "system_lifecycle", "Low", False),
    5: ("Sysmon: Process terminated", "execution", "Informational", True),
    6: ("Sysmon: Driver loaded", "persistence", "Low", True),
    7: ("Sysmon: Image loaded", "execution", "Informational", True),
    8: ("Sysmon: CreateRemoteThread detected", "defense_evasion", "High", False),
    9: ("Sysmon: RawAccessRead detected", "collection", "High", False),
    10: ("Sysmon: ProcessAccess detected", "credential_access", "Medium", True),
    11: ("Sysmon: FileCreate detected", "execution", "Informational", True),
    12: ("Sysmon: Registry object added or deleted", "persistence", "Informational", True),
    13: ("Sysmon: Registry value set", "persistence", "Informational", True),
    14: ("Sysmon: Registry object renamed", "persistence", "Informational", True),
    15: ("Sysmon: FileCreateStreamHash (ADS) detected", "defense_evasion", "High", False),
    16: ("Sysmon: Service configuration state changed", "defense_evasion", "Medium", False),
    17: ("Sysmon: Pipe Created", "lateral_movement", "Informational", True),
    18: ("Sysmon: Pipe Connected", "lateral_movement", "Informational", True),
    19: ("Sysmon: WmiEventFilter activity detected", "persistence", "High", False),
    20: ("Sysmon: WmiEventConsumer activity detected", "persistence", "High", False),
    21: ("Sysmon: WmiEventConsumerToFilter activity detected", "persistence", "High", False),
    22: ("Sysmon: DNS query", "network", "Informational", True),
    23: ("Sysmon: File Delete archived", "defense_evasion", "Informational", True),
    24: ("Sysmon: Clipboard change", "collection", "Informational", True),
    25: ("Sysmon: Process Tampering (Herpaderping/Hollowing)", "defense_evasion", "Critical", False),
    26: ("Sysmon: File Delete logged", "defense_evasion", "Informational", True),
    27: ("Sysmon: File Block Executable", "execution", "High", False),
    28: ("Sysmon: File Block Shredding", "defense_evasion", "High", False),
    29: ("Sysmon: File Executable Detected", "execution", "Low", True),
}


def lookup_event_definition(event_id, channel="", provider=""):
    # Return (title, category, default_severity, noisy_cap) for an official Microsoft Event ID.
    ch = (channel or "").lower()
    prov = (provider or "").lower()
    if "sysmon" in ch or "sysmon" in prov:
        if event_id in SYSMON_EVENT_CATALOG:
            return SYSMON_EVENT_CATALOG[event_id]
    if event_id in OFFICIAL_EVENT_CATALOG:
        # Event ID 4 is overloaded across OpenSSH vs BITS vs Sysmon; disambiguate cleanly.
        if event_id == 4 and "openssh" in ch:
            return ("OpenSSH operational/authentication event", "authentication", "Low", True)
        return OFFICIAL_EVENT_CATALOG[event_id]
    return None
