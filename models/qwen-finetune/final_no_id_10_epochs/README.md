---
tags:
- sentence-transformers
- sentence-similarity
- feature-extraction
- dense
- generated_from_trainer
- dataset_size:12813
- loss:MultipleNegativesRankingLoss
base_model: Qwen/Qwen3-Embedding-0.6B
widget:
- source_sentence: 'Instruct: Given a cybersecurity incident description, retrieve
    the relevant MITRE ATT&CK technique.

    Query: [metaMain](https://attack.mitre.org/software/S1059) registered a WMI event
    subscription consumer called "hard_disk_stat" to establish persistence.(Citation:
    SentinelLabs Metador Sept 2022)'
  sentences:
  - 'Adversaries may attempt to exploit a weakness in an Internet-facing host or system
    to initially access a network. The weakness in the system can be a software bug,
    a temporary glitch, or a misconfiguration.


    Exploited applications are often websites/web servers, but can also include databases
    (like SQL), standard services (like SMB or SSH), network device administration
    and management protocols (like SNMP and Smart Install), and any other system with
    Internet-accessible open sockets.(Citation: NVD CVE-2016-6662)(Citation: CIS Multiple
    SMB Vulnerabilities)(Citation: US-CERT TA18-106A Network Infrastructure Devices
    2018)(Citation: Cisco Blog Legacy Device Attacks)(Citation: NVD CVE-2014-7169)
    On ESXi infrastructure, adversaries may exploit exposed OpenSLP services; they
    may alternatively exploit exposed VMware vCenter servers.(Citation: Recorded Future
    ESXiArgs Ransomware 2023)(Citation: Ars Technica VMWare Code Execution Vulnerability
    2021) Depending on the flaw being exploited, this may also involve [Exploitation
    for Defense Evasion](https://attack.mitre.org/techniques/T1211) or [Exploitation
    for Client Execution](https://attack.mitre.org/techniques/T1203).


    If an application is hosted on cloud-based infrastructure and/or is containerized,
    then exploiting it may lead to compromise of the underlying instance or container.
    This can allow an adversary a path to access the cloud or container APIs (e.g.,
    via the [Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005)),
    exploit container host access via [Escape to Host](https://attack.mitre.org/techniques/T1611),
    or take advantage of weak identity and access management policies.


    Adversaries may also exploit edge network infrastructure and related appliances,
    specifically targeting devices that do not support robust host-based defenses.(Citation:
    Mandiant Fortinet Zero Day)(Citation: Wired Russia Cyberwar)


    For websites and databases, the OWASP top 10 and CWE top 25 highlight the most
    common web-based vulnerabilities.(Citation: OWASP Top 10)(Citation: CWE top 25)'
  - "Adversaries may inject malicious code into process via Extra Window Memory (EWM)\
    \ in order to evade process-based defenses as well as possibly elevate privileges.\
    \ EWM injection is a method of executing arbitrary code in the address space of\
    \ a separate live process. \n\nBefore creating a window, graphical Windows-based\
    \ processes must prescribe to or register a windows class, which stipulate appearance\
    \ and behavior (via windows procedures, which are functions that handle input/output\
    \ of data).(Citation: Microsoft Window Classes) Registration of new windows classes\
    \ can include a request for up to 40 bytes of EWM to be appended to the allocated\
    \ memory of each instance of that class. This EWM is intended to store data specific\
    \ to that window and has specific application programming interface (API) functions\
    \ to set and get its value. (Citation: Microsoft GetWindowLong function) (Citation:\
    \ Microsoft SetWindowLong function)\n\nAlthough small, the EWM is large enough\
    \ to store a 32-bit pointer and is often used to point to a windows procedure.\
    \ Malware may possibly utilize this memory location in part of an attack chain\
    \ that includes writing code to shared sections of the process’s memory, placing\
    \ a pointer to the code in EWM, then invoking execution by returning execution\
    \ control to the address in the process’s EWM.\n\nExecution granted through EWM\
    \ injection may allow access to both the target process's memory and possibly\
    \ elevated privileges. Writing payloads to shared sections also avoids the use\
    \ of highly monitored API calls such as <code>WriteProcessMemory</code> and <code>CreateRemoteThread</code>.(Citation:\
    \ Elastic Process Injection July 2017) More sophisticated malware samples may\
    \ also potentially bypass protection mechanisms such as data execution prevention\
    \ (DEP) by triggering a combination of windows procedures and other system functions\
    \ that will rewrite the malicious payload inside an executable portion of the\
    \ target process.  (Citation: MalwareTech Power Loader Aug 2013) (Citation: WeLiveSecurity\
    \ Gapz and Redyms Mar 2013)\n\nRunning code in the context of another process\
    \ may allow access to the process's memory, system/network resources, and possibly\
    \ elevated privileges. Execution via EWM injection may also evade detection from\
    \ security products since the execution is masked under a legitimate process. "
  - 'Adversaries may establish persistence and elevate privileges by executing malicious
    content triggered by a Windows Management Instrumentation (WMI) event subscription.
    WMI can be used to install event filters, providers, consumers, and bindings that
    execute code when a defined event occurs. Examples of events that may be subscribed
    to are the wall clock time, user login, or the computer''s uptime.(Citation: Mandiant
    M-Trends 2015)


    Adversaries may use the capabilities of WMI to subscribe to an event and execute
    arbitrary code when that event occurs, providing persistence on a system.(Citation:
    FireEye WMI SANS 2015)(Citation: FireEye WMI 2015) Adversaries may also compile
    WMI scripts – using `mofcomp.exe`  –into Windows Management Object (MOF) files
    (.mof extension) that can be used to create a malicious subscription.(Citation:
    Dell WMI Persistence)(Citation: Microsoft MOF May 2018)


    WMI subscription execution is proxied by the WMI Provider Host process (WmiPrvSe.exe)
    and thus may result in elevated SYSTEM privileges.'
- source_sentence: 'Instruct: Given a cybersecurity incident description, retrieve
    the relevant MITRE ATT&CK technique.

    Query: [Ajax Security Team](https://attack.mitre.org/groups/G0130) has used personalized
    spearphishing attachments.(Citation: Check Point Rocket Kitten)'
  sentences:
  - 'Adversaries may send spearphishing emails with a malicious attachment in an attempt
    to gain access to victim systems. Spearphishing attachment is a specific variant
    of spearphishing. Spearphishing attachment is different from other forms of spearphishing
    in that it employs the use of malware attached to an email. All forms of spearphishing
    are electronically delivered social engineering targeted at a specific individual,
    company, or industry. In this scenario, adversaries attach a file to the spearphishing
    email and usually rely upon [User Execution](https://attack.mitre.org/techniques/T1204)
    to gain execution.(Citation: Unit 42 DarkHydrus July 2018) Spearphishing may also
    involve social engineering techniques, such as posing as a trusted source.


    There are many options for the attachment such as Microsoft Office documents,
    executables, PDFs, or archived files. Upon opening the attachment (and potentially
    clicking past protections), the adversary''s payload exploits a vulnerability
    or directly executes on the user''s system. The text of the spearphishing email
    usually tries to give a plausible reason why the file should be opened, and may
    explain how to bypass system protections in order to do so. The email may also
    contain instructions on how to decrypt an attachment, such as a zip file password,
    in order to evade email boundary defenses. Adversaries frequently manipulate file
    extensions and icons in order to make attached executables appear to be document
    files, or files exploiting one application appear to be a file for a different
    one. '
  - "Adversaries may inject malicious code into process via Extra Window Memory (EWM)\
    \ in order to evade process-based defenses as well as possibly elevate privileges.\
    \ EWM injection is a method of executing arbitrary code in the address space of\
    \ a separate live process. \n\nBefore creating a window, graphical Windows-based\
    \ processes must prescribe to or register a windows class, which stipulate appearance\
    \ and behavior (via windows procedures, which are functions that handle input/output\
    \ of data).(Citation: Microsoft Window Classes) Registration of new windows classes\
    \ can include a request for up to 40 bytes of EWM to be appended to the allocated\
    \ memory of each instance of that class. This EWM is intended to store data specific\
    \ to that window and has specific application programming interface (API) functions\
    \ to set and get its value. (Citation: Microsoft GetWindowLong function) (Citation:\
    \ Microsoft SetWindowLong function)\n\nAlthough small, the EWM is large enough\
    \ to store a 32-bit pointer and is often used to point to a windows procedure.\
    \ Malware may possibly utilize this memory location in part of an attack chain\
    \ that includes writing code to shared sections of the process’s memory, placing\
    \ a pointer to the code in EWM, then invoking execution by returning execution\
    \ control to the address in the process’s EWM.\n\nExecution granted through EWM\
    \ injection may allow access to both the target process's memory and possibly\
    \ elevated privileges. Writing payloads to shared sections also avoids the use\
    \ of highly monitored API calls such as <code>WriteProcessMemory</code> and <code>CreateRemoteThread</code>.(Citation:\
    \ Elastic Process Injection July 2017) More sophisticated malware samples may\
    \ also potentially bypass protection mechanisms such as data execution prevention\
    \ (DEP) by triggering a combination of windows procedures and other system functions\
    \ that will rewrite the malicious payload inside an executable portion of the\
    \ target process.  (Citation: MalwareTech Power Loader Aug 2013) (Citation: WeLiveSecurity\
    \ Gapz and Redyms Mar 2013)\n\nRunning code in the context of another process\
    \ may allow access to the process's memory, system/network resources, and possibly\
    \ elevated privileges. Execution via EWM injection may also evade detection from\
    \ security products since the execution is masked under a legitimate process. "
  - 'Adversaries may use an OSI non-application layer protocol for communication between
    host and C2 server or among infected hosts within a network. The list of possible
    protocols is extensive.(Citation: Wikipedia OSI) Specific examples include use
    of network layer protocols, such as the Internet Control Message Protocol (ICMP),
    transport layer protocols, such as the User Datagram Protocol (UDP), session layer
    protocols, such as Socket Secure (SOCKS), as well as redirected/tunneled protocols,
    such as Serial over LAN (SOL).


    ICMP communication between hosts is one example.(Citation: Cisco Synful Knock
    Evolution) Because ICMP is part of the Internet Protocol Suite, it is required
    to be implemented by all IP-compatible hosts.(Citation: Microsoft ICMP) However,
    it is not as commonly monitored as other Internet Protocols such as TCP or UDP
    and may be used by adversaries to hide communications.


    In ESXi environments, adversaries may leverage the Virtual Machine Communication
    Interface (VMCI) for communication between guest virtual machines and the ESXi
    host. This traffic is similar to client-server communications on traditional network
    sockets but is localized to the physical machine running the ESXi host, meaning
    it does not traverse external networks (routers, switches). This results in communications
    that are invisible to external monitoring and standard networking tools like tcpdump,
    netstat, nmap, and Wireshark. By adding a VMCI backdoor to a compromised ESXi
    host, adversaries may persistently regain access from any guest VM to the compromised
    ESXi host’s backdoor, regardless of network segmentation or firewall rules in
    place.(Citation: Google Cloud Threat Intelligence VMWare ESXi Zero-Day 2023)'
- source_sentence: 'Instruct: Given a cybersecurity incident description, retrieve
    the relevant MITRE ATT&CK technique.

    Query: [APT32](https://attack.mitre.org/groups/G0050) used the <code>netstat -anpo
    tcp</code> command to display TCP connections on the victim''s machine.(Citation:
    Cybereason Cobalt Kitty 2017)'
  sentences:
  - "Adversaries may attempt to get a listing of network connections to or from the\
    \ compromised system they are currently accessing or from remote systems by querying\
    \ for information over the network. \n\nAn adversary who gains access to a system\
    \ that is part of a cloud-based environment may map out Virtual Private Clouds\
    \ or Virtual Networks in order to determine what systems and services are connected.\
    \ The actions performed are likely the same types of discovery techniques depending\
    \ on the operating system, but the resulting information may include details about\
    \ the networked cloud environment relevant to the adversary's goals. Cloud providers\
    \ may have different ways in which their virtual networks operate.(Citation: Amazon\
    \ AWS VPC Guide)(Citation: Microsoft Azure Virtual Network Overview)(Citation:\
    \ Google VPC Overview) Similarly, adversaries who gain access to network devices\
    \ may also perform similar discovery activities to gather information about connected\
    \ systems and services.\n\nUtilities and commands that acquire this information\
    \ include [netstat](https://attack.mitre.org/software/S0104), \"net use,\" and\
    \ \"net session\" with [Net](https://attack.mitre.org/software/S0039). In Mac\
    \ and Linux, [netstat](https://attack.mitre.org/software/S0104) and <code>lsof</code>\
    \ can be used to list current connections. <code>who -a</code> and <code>w</code>\
    \ can be used to show which users are currently logged in, similar to \"net session\"\
    . Additionally, built-in features native to network devices and [Network Device\
    \ CLI](https://attack.mitre.org/techniques/T1059/008) may be used (e.g. <code>show\
    \ ip sockets</code>, <code>show tcp brief</code>).(Citation: US-CERT-TA18-106A)\
    \ On ESXi servers, the command `esxi network ip connection list` can be used to\
    \ list active network connections.(Citation: Sygnia ESXi Ransomware 2025)"
  - 'Adversaries may attempt to identify the primary user, currently logged in user,
    set of users that commonly uses a system, or whether a user is actively using
    the system. They may do this, for example, by retrieving account usernames or
    by using [OS Credential Dumping](https://attack.mitre.org/techniques/T1003). The
    information may be collected in a number of different ways using other Discovery
    techniques, because user and username details are prevalent throughout a system
    and include running process ownership, file/directory ownership, session information,
    and system logs. Adversaries may use the information from [System Owner/User Discovery](https://attack.mitre.org/techniques/T1033)
    during automated discovery to shape follow-on behaviors, including whether or
    not the adversary fully infects the target and/or attempts specific actions.


    Various utilities and commands may acquire this information, including <code>whoami</code>.
    In macOS and Linux, the currently logged in user can be identified with <code>w</code>
    and <code>who</code>. On macOS the <code>dscl . list /Users | grep -v ''_''</code>
    command can also be used to enumerate user accounts. Environment variables, such
    as <code>%USERNAME%</code> and <code>$USER</code>, may also be used to access
    this information.


    On network devices, [Network Device CLI](https://attack.mitre.org/techniques/T1059/008)
    commands such as `show users` and `show ssh` can be used to display users currently
    logged into the device.(Citation: show_ssh_users_cmd_cisco)(Citation: US-CERT
    TA18-106A Network Infrastructure Devices 2018)'
  - 'Adversaries may abuse the Windows Task Scheduler to perform task scheduling for
    initial or recurring execution of malicious code. There are multiple ways to access
    the Task Scheduler in Windows. The [schtasks](https://attack.mitre.org/software/S0111)
    utility can be run directly on the command line, or the Task Scheduler can be
    opened through the GUI within the Administrator Tools section of the Control Panel.(Citation:
    Stack Overflow) In some cases, adversaries have used a .NET wrapper for the Windows
    Task Scheduler, and alternatively, adversaries have used the Windows netapi32
    library and [Windows Management Instrumentation](https://attack.mitre.org/techniques/T1047)
    (WMI) to create a scheduled task. Adversaries may also utilize the Powershell
    Cmdlet `Invoke-CimMethod`, which leverages WMI class `PS_ScheduledTask` to create
    a scheduled task via an XML path.(Citation: Red Canary - Atomic Red Team)


    An adversary may use Windows Task Scheduler to execute programs at system startup
    or on a scheduled basis for persistence. The Windows Task Scheduler can also be
    abused to conduct remote Execution as part of Lateral Movement and/or to run a
    process under the context of a specified account (such as SYSTEM). Similar to
    [System Binary Proxy Execution](https://attack.mitre.org/techniques/T1218), adversaries
    have also abused the Windows Task Scheduler to potentially mask one-time execution
    under signed/trusted system processes.(Citation: ProofPoint Serpent)


    Adversaries may also create "hidden" scheduled tasks (i.e. [Hide Artifacts](https://attack.mitre.org/techniques/T1564))
    that may not be visible to defender tools and manual queries used to enumerate
    tasks. Specifically, an adversary may hide a task from `schtasks /query` and the
    Task Scheduler by deleting the associated Security Descriptor (SD) registry value
    (where deletion of this value must be completed using SYSTEM permissions).(Citation:
    SigmaHQ)(Citation: Tarrask scheduled task) Adversaries may also employ alternate
    methods to hide tasks, such as altering the metadata (e.g., `Index` value) within
    associated registry keys.(Citation: Defending Against Scheduled Task Attacks in
    Windows Environments) '
- source_sentence: 'Instruct: Given a cybersecurity incident description, retrieve
    the relevant MITRE ATT&CK technique.

    Query: [HAFNIUM](https://attack.mitre.org/groups/G0125) has abused service principals
    in compromised environments to enable data exfiltration.(Citation: Microsoft Silk
    Typhoon MAR 2025)'
  sentences:
  - "Adversaries may inject malicious code into process via Extra Window Memory (EWM)\
    \ in order to evade process-based defenses as well as possibly elevate privileges.\
    \ EWM injection is a method of executing arbitrary code in the address space of\
    \ a separate live process. \n\nBefore creating a window, graphical Windows-based\
    \ processes must prescribe to or register a windows class, which stipulate appearance\
    \ and behavior (via windows procedures, which are functions that handle input/output\
    \ of data).(Citation: Microsoft Window Classes) Registration of new windows classes\
    \ can include a request for up to 40 bytes of EWM to be appended to the allocated\
    \ memory of each instance of that class. This EWM is intended to store data specific\
    \ to that window and has specific application programming interface (API) functions\
    \ to set and get its value. (Citation: Microsoft GetWindowLong function) (Citation:\
    \ Microsoft SetWindowLong function)\n\nAlthough small, the EWM is large enough\
    \ to store a 32-bit pointer and is often used to point to a windows procedure.\
    \ Malware may possibly utilize this memory location in part of an attack chain\
    \ that includes writing code to shared sections of the process’s memory, placing\
    \ a pointer to the code in EWM, then invoking execution by returning execution\
    \ control to the address in the process’s EWM.\n\nExecution granted through EWM\
    \ injection may allow access to both the target process's memory and possibly\
    \ elevated privileges. Writing payloads to shared sections also avoids the use\
    \ of highly monitored API calls such as <code>WriteProcessMemory</code> and <code>CreateRemoteThread</code>.(Citation:\
    \ Elastic Process Injection July 2017) More sophisticated malware samples may\
    \ also potentially bypass protection mechanisms such as data execution prevention\
    \ (DEP) by triggering a combination of windows procedures and other system functions\
    \ that will rewrite the malicious payload inside an executable portion of the\
    \ target process.  (Citation: MalwareTech Power Loader Aug 2013) (Citation: WeLiveSecurity\
    \ Gapz and Redyms Mar 2013)\n\nRunning code in the context of another process\
    \ may allow access to the process's memory, system/network resources, and possibly\
    \ elevated privileges. Execution via EWM injection may also evade detection from\
    \ security products since the execution is masked under a legitimate process. "
  - 'Adversaries may obtain and abuse credentials of existing accounts as a means
    of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.
    Compromised credentials may be used to bypass access controls placed on various
    resources on systems within the network and may even be used for persistent access
    to remote systems and externally available services, such as VPNs, Outlook Web
    Access, network devices, and remote desktop.(Citation: volexity_0day_sophos_FW)
    Compromised credentials may also grant an adversary increased privilege to specific
    systems or access to restricted areas of the network. Adversaries may choose not
    to use malware or tools in conjunction with the legitimate access those credentials
    provide to make it harder to detect their presence.


    In some cases, adversaries may abuse inactive accounts: for example, those belonging
    to individuals who are no longer part of an organization. Using these accounts
    may allow the adversary to evade detection, as the original account user will
    not be present to identify any anomalous activity taking place on their account.(Citation:
    CISA MFA PrintNightmare)


    The overlap of permissions for local, domain, and cloud accounts across a network
    of systems is of concern because the adversary may be able to pivot across accounts
    and systems to reach a high level of access (i.e., domain or enterprise administrator)
    to bypass access controls set within the enterprise.(Citation: TechNet Credential
    Theft)'
  - "Valid accounts in cloud environments may allow adversaries to perform actions\
    \ to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion.\
    \ Cloud accounts are those created and configured by an organization for use by\
    \ users, remote support, services, or for administration of resources within a\
    \ cloud service provider or SaaS application. Cloud Accounts can exist solely\
    \ in the cloud; alternatively, they may be hybrid-joined between on-premises systems\
    \ and the cloud through syncing or federation with other identity sources such\
    \ as Windows Active Directory.(Citation: AWS Identity Federation)(Citation: Google\
    \ Federating GC)(Citation: Microsoft Deploying AD Federation)\n\nService or user\
    \ accounts may be targeted by adversaries through [Brute Force](https://attack.mitre.org/techniques/T1110),\
    \ [Phishing](https://attack.mitre.org/techniques/T1566), or various other means\
    \ to gain access to the environment. Federated or synced accounts may be a pathway\
    \ for the adversary to affect both on-premises systems and cloud environments\
    \ - for example, by leveraging shared credentials to log onto [Remote Services](https://attack.mitre.org/techniques/T1021).\
    \ High privileged cloud accounts, whether federated, synced, or cloud-only, may\
    \ also allow pivoting to on-premises environments by leveraging SaaS-based [Software\
    \ Deployment Tools](https://attack.mitre.org/techniques/T1072) to run commands\
    \ on hybrid-joined devices.\n\nAn adversary may create long lasting [Additional\
    \ Cloud Credentials](https://attack.mitre.org/techniques/T1098/001) on a compromised\
    \ cloud account to maintain persistence in the environment. Such credentials may\
    \ also be used to bypass security controls such as multi-factor authentication.\
    \ \n\nCloud accounts may also be able to assume [Temporary Elevated Cloud Access](https://attack.mitre.org/techniques/T1548/005)\
    \ or other privileges through various means within the environment. Misconfigurations\
    \ in role assignments or role assumption policies may allow an adversary to use\
    \ these mechanisms to leverage permissions outside the intended scope of the account.\
    \ Such over privileged accounts may be used to harvest sensitive data from online\
    \ storage accounts and databases through [Cloud API](https://attack.mitre.org/techniques/T1059/009)\
    \ or other methods. For example, in Azure environments, adversaries may target\
    \ Azure Managed Identities, which allow associated Azure resources to request\
    \ access tokens. By compromising a resource with an attached Managed Identity,\
    \ such as an Azure VM, adversaries may be able to [Steal Application Access Token](https://attack.mitre.org/techniques/T1528)s\
    \ to move laterally across the cloud environment.(Citation: SpecterOps Managed\
    \ Identity 2022)"
- source_sentence: 'Instruct: Given a cybersecurity incident description, retrieve
    the relevant MITRE ATT&CK technique.

    Query: [KGH_SPY](https://attack.mitre.org/software/S0526) can perform keylogging
    by polling the <code>GetAsyncKeyState()</code> function.(Citation: Cybereason
    Kimsuky November 2020)'
  sentences:
  - 'Adversaries may attempt to get information about running processes on a system.
    Information obtained could be used to gain an understanding of common software/applications
    running on systems within the network. Administrator or otherwise elevated access
    may provide better process details. Adversaries may use the information from [Process
    Discovery](https://attack.mitre.org/techniques/T1057) during automated discovery
    to shape follow-on behaviors, including whether or not the adversary fully infects
    the target and/or attempts specific actions.


    In Windows environments, adversaries could obtain details on running processes
    using the [Tasklist](https://attack.mitre.org/software/S0057) utility via [cmd](https://attack.mitre.org/software/S0106)
    or <code>Get-Process</code> via [PowerShell](https://attack.mitre.org/techniques/T1059/001).
    Information about processes can also be extracted from the output of [Native API](https://attack.mitre.org/techniques/T1106)
    calls such as <code>CreateToolhelp32Snapshot</code>. In Mac and Linux, this is
    accomplished with the <code>ps</code> command. Adversaries may also opt to enumerate
    processes via `/proc`. ESXi also supports use of the `ps` command, as well as
    `esxcli system process list`.(Citation: Sygnia ESXi Ransomware 2025)(Citation:
    Crowdstrike Hypervisor Jackpotting Pt 2 2021)


    On network devices, [Network Device CLI](https://attack.mitre.org/techniques/T1059/008)
    commands such as `show processes` can be used to display current running processes.(Citation:
    US-CERT-TA18-106A)(Citation: show_processes_cisco_cmd)'
  - 'Adversaries may log user keystrokes to intercept credentials as the user types
    them. Keylogging is likely to be used to acquire credentials for new access opportunities
    when [OS Credential Dumping](https://attack.mitre.org/techniques/T1003) efforts
    are not effective, and may require an adversary to intercept keystrokes on a system
    for a substantial period of time before credentials can be successfully captured.
    In order to increase the likelihood of capturing credentials quickly, an adversary
    may also perform actions such as clearing browser cookies to force users to reauthenticate
    to systems.(Citation: Talos Kimsuky Nov 2021)


    Keylogging is the most prevalent type of input capture, with many different ways
    of intercepting keystrokes.(Citation: Adventures of a Keystroke) Some methods
    include:


    * Hooking API callbacks used for processing keystrokes. Unlike [Credential API
    Hooking](https://attack.mitre.org/techniques/T1056/004), this focuses solely on
    API functions intended for processing keystroke data.

    * Reading raw keystroke data from the hardware buffer.

    * Windows Registry modifications.

    * Custom drivers.

    * [Modify System Image](https://attack.mitre.org/techniques/T1601) may provide
    adversaries with hooks into the operating system of network devices to read raw
    keystrokes for login sessions.(Citation: Cisco Blog Legacy Device Attacks) '
  - "Adversaries may inject malicious code into process via Extra Window Memory (EWM)\
    \ in order to evade process-based defenses as well as possibly elevate privileges.\
    \ EWM injection is a method of executing arbitrary code in the address space of\
    \ a separate live process. \n\nBefore creating a window, graphical Windows-based\
    \ processes must prescribe to or register a windows class, which stipulate appearance\
    \ and behavior (via windows procedures, which are functions that handle input/output\
    \ of data).(Citation: Microsoft Window Classes) Registration of new windows classes\
    \ can include a request for up to 40 bytes of EWM to be appended to the allocated\
    \ memory of each instance of that class. This EWM is intended to store data specific\
    \ to that window and has specific application programming interface (API) functions\
    \ to set and get its value. (Citation: Microsoft GetWindowLong function) (Citation:\
    \ Microsoft SetWindowLong function)\n\nAlthough small, the EWM is large enough\
    \ to store a 32-bit pointer and is often used to point to a windows procedure.\
    \ Malware may possibly utilize this memory location in part of an attack chain\
    \ that includes writing code to shared sections of the process’s memory, placing\
    \ a pointer to the code in EWM, then invoking execution by returning execution\
    \ control to the address in the process’s EWM.\n\nExecution granted through EWM\
    \ injection may allow access to both the target process's memory and possibly\
    \ elevated privileges. Writing payloads to shared sections also avoids the use\
    \ of highly monitored API calls such as <code>WriteProcessMemory</code> and <code>CreateRemoteThread</code>.(Citation:\
    \ Elastic Process Injection July 2017) More sophisticated malware samples may\
    \ also potentially bypass protection mechanisms such as data execution prevention\
    \ (DEP) by triggering a combination of windows procedures and other system functions\
    \ that will rewrite the malicious payload inside an executable portion of the\
    \ target process.  (Citation: MalwareTech Power Loader Aug 2013) (Citation: WeLiveSecurity\
    \ Gapz and Redyms Mar 2013)\n\nRunning code in the context of another process\
    \ may allow access to the process's memory, system/network resources, and possibly\
    \ elevated privileges. Execution via EWM injection may also evade detection from\
    \ security products since the execution is masked under a legitimate process. "
pipeline_tag: sentence-similarity
library_name: sentence-transformers
metrics:
- cosine_accuracy
model-index:
- name: SentenceTransformer based on Qwen/Qwen3-Embedding-0.6B
  results:
  - task:
      type: triplet
      name: Triplet
    dataset:
      name: mitre val
      type: mitre-val
    metrics:
    - type: cosine_accuracy
      value: 0.9987515807151794
      name: Cosine Accuracy
---

# SentenceTransformer based on Qwen/Qwen3-Embedding-0.6B

This is a [sentence-transformers](https://www.SBERT.net) model finetuned from [Qwen/Qwen3-Embedding-0.6B](https://huggingface.co/Qwen/Qwen3-Embedding-0.6B). It maps sentences & paragraphs to a 1024-dimensional dense vector space and can be used for semantic textual similarity, semantic search, paraphrase mining, text classification, clustering, and more.

## Model Details

### Model Description
- **Model Type:** Sentence Transformer
- **Base model:** [Qwen/Qwen3-Embedding-0.6B](https://huggingface.co/Qwen/Qwen3-Embedding-0.6B) <!-- at revision c54f2e6e80b2d7b7de06f51cec4959f6b3e03418 -->
- **Maximum Sequence Length:** 2048 tokens
- **Output Dimensionality:** 1024 dimensions
- **Similarity Function:** Cosine Similarity
<!-- - **Training Dataset:** Unknown -->
<!-- - **Language:** Unknown -->
<!-- - **License:** Unknown -->

### Model Sources

- **Documentation:** [Sentence Transformers Documentation](https://sbert.net)
- **Repository:** [Sentence Transformers on GitHub](https://github.com/huggingface/sentence-transformers)
- **Hugging Face:** [Sentence Transformers on Hugging Face](https://huggingface.co/models?library=sentence-transformers)

### Full Model Architecture

```
SentenceTransformer(
  (0): Transformer({'max_seq_length': 2048, 'do_lower_case': False, 'architecture': 'PeftModel'})
  (1): Pooling({'word_embedding_dimension': 1024, 'pooling_mode_cls_token': False, 'pooling_mode_mean_tokens': False, 'pooling_mode_max_tokens': False, 'pooling_mode_mean_sqrt_len_tokens': False, 'pooling_mode_weightedmean_tokens': False, 'pooling_mode_lasttoken': True, 'include_prompt': True})
)
```

## Usage

### Direct Usage (Sentence Transformers)

First install the Sentence Transformers library:

```bash
pip install -U sentence-transformers
```

Then you can load this model and run inference.
```python
from sentence_transformers import SentenceTransformer

# Download from the 🤗 Hub
model = SentenceTransformer("sentence_transformers_model_id")
# Run inference
sentences = [
    'Instruct: Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique.\nQuery: [KGH_SPY](https://attack.mitre.org/software/S0526) can perform keylogging by polling the <code>GetAsyncKeyState()</code> function.(Citation: Cybereason Kimsuky November 2020)',
    'Adversaries may log user keystrokes to intercept credentials as the user types them. Keylogging is likely to be used to acquire credentials for new access opportunities when [OS Credential Dumping](https://attack.mitre.org/techniques/T1003) efforts are not effective, and may require an adversary to intercept keystrokes on a system for a substantial period of time before credentials can be successfully captured. In order to increase the likelihood of capturing credentials quickly, an adversary may also perform actions such as clearing browser cookies to force users to reauthenticate to systems.(Citation: Talos Kimsuky Nov 2021)\n\nKeylogging is the most prevalent type of input capture, with many different ways of intercepting keystrokes.(Citation: Adventures of a Keystroke) Some methods include:\n\n* Hooking API callbacks used for processing keystrokes. Unlike [Credential API Hooking](https://attack.mitre.org/techniques/T1056/004), this focuses solely on API functions intended for processing keystroke data.\n* Reading raw keystroke data from the hardware buffer.\n* Windows Registry modifications.\n* Custom drivers.\n* [Modify System Image](https://attack.mitre.org/techniques/T1601) may provide adversaries with hooks into the operating system of network devices to read raw keystrokes for login sessions.(Citation: Cisco Blog Legacy Device Attacks) ',
    "Adversaries may inject malicious code into process via Extra Window Memory (EWM) in order to evade process-based defenses as well as possibly elevate privileges. EWM injection is a method of executing arbitrary code in the address space of a separate live process. \n\nBefore creating a window, graphical Windows-based processes must prescribe to or register a windows class, which stipulate appearance and behavior (via windows procedures, which are functions that handle input/output of data).(Citation: Microsoft Window Classes) Registration of new windows classes can include a request for up to 40 bytes of EWM to be appended to the allocated memory of each instance of that class. This EWM is intended to store data specific to that window and has specific application programming interface (API) functions to set and get its value. (Citation: Microsoft GetWindowLong function) (Citation: Microsoft SetWindowLong function)\n\nAlthough small, the EWM is large enough to store a 32-bit pointer and is often used to point to a windows procedure. Malware may possibly utilize this memory location in part of an attack chain that includes writing code to shared sections of the process’s memory, placing a pointer to the code in EWM, then invoking execution by returning execution control to the address in the process’s EWM.\n\nExecution granted through EWM injection may allow access to both the target process's memory and possibly elevated privileges. Writing payloads to shared sections also avoids the use of highly monitored API calls such as <code>WriteProcessMemory</code> and <code>CreateRemoteThread</code>.(Citation: Elastic Process Injection July 2017) More sophisticated malware samples may also potentially bypass protection mechanisms such as data execution prevention (DEP) by triggering a combination of windows procedures and other system functions that will rewrite the malicious payload inside an executable portion of the target process.  (Citation: MalwareTech Power Loader Aug 2013) (Citation: WeLiveSecurity Gapz and Redyms Mar 2013)\n\nRunning code in the context of another process may allow access to the process's memory, system/network resources, and possibly elevated privileges. Execution via EWM injection may also evade detection from security products since the execution is masked under a legitimate process. ",
]
embeddings = model.encode(sentences)
print(embeddings.shape)
# [3, 1024]

# Get the similarity scores for the embeddings
similarities = model.similarity(embeddings, embeddings)
print(similarities)
# tensor([[1.0000, 0.6749, 0.0027],
#         [0.6749, 1.0000, 0.0802],
#         [0.0027, 0.0802, 1.0000]])
```

<!--
### Direct Usage (Transformers)

<details><summary>Click to see the direct usage in Transformers</summary>

</details>
-->

<!--
### Downstream Usage (Sentence Transformers)

You can finetune this model on your own dataset.

<details><summary>Click to expand</summary>

</details>
-->

<!--
### Out-of-Scope Use

*List how the model may foreseeably be misused and address what users ought not to do with the model.*
-->

## Evaluation

### Metrics

#### Triplet

* Dataset: `mitre-val`
* Evaluated with [<code>TripletEvaluator</code>](https://sbert.net/docs/package_reference/sentence_transformer/evaluation.html#sentence_transformers.evaluation.TripletEvaluator)

| Metric              | Value      |
|:--------------------|:-----------|
| **cosine_accuracy** | **0.9988** |

<!--
## Bias, Risks and Limitations

*What are the known or foreseeable issues stemming from this model? You could also flag here known failure cases or weaknesses of the model.*
-->

<!--
### Recommendations

*What are recommendations with respect to the foreseeable issues? For example, filtering explicit content.*
-->

## Training Details

### Training Dataset

#### Unnamed Dataset

* Size: 12,813 training samples
* Columns: <code>anchor</code>, <code>positive</code>, and <code>negative</code>
* Approximate statistics based on the first 1000 samples:
  |         | anchor                                                                              | positive                                                                             | negative                                                                             |
  |:--------|:------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------|
  | type    | string                                                                              | string                                                                               | string                                                                               |
  | details | <ul><li>min: 45 tokens</li><li>mean: 79.94 tokens</li><li>max: 250 tokens</li></ul> | <ul><li>min: 34 tokens</li><li>mean: 322.21 tokens</li><li>max: 982 tokens</li></ul> | <ul><li>min: 94 tokens</li><li>mean: 419.95 tokens</li><li>max: 526 tokens</li></ul> |
* Samples:
  | anchor                                                                                                                                                                                                                                                                                                                                                                  | positive                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | negative                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
  |:------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
  | <code>Instruct: Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique.<br>Query: [Babuk](https://attack.mitre.org/software/S0638) can enumerate disk volumes, get disk information, and query service status.(Citation: McAfee Babuk February 2021)</code>                                                                           | <code>Adversaries may enumerate local drives, disks, and/or volumes and their attributes like total or free space and volume serial number. This can be done to prepare for ransomware-related encryption, to perform [Lateral Movement](https://attack.mitre.org/tactics/TA0109), or as a precursor to [Direct Volume Access](https://attack.mitre.org/techniques/T1006). <br><br>On ESXi systems, adversaries may use [Hypervisor CLI](https://attack.mitre.org/techniques/T1059/012) commands such as `esxcli` to list storage connected to the host as well as `.vmdk` files.(Citation: TrendMicro)(Citation: TrendMicro ESXI Ransomware)<br><br>On Windows systems, adversaries can use `wmic logicaldisk get` to find information about local network drives. They can also use `Get-PSDrive` in PowerShell to retrieve drives and may additionally use Windows API functions such as `GetDriveType`.(Citation: Trend Micro MUSTANG PANDA PUBLOAD HIUPAN SEPTEMBER 2024)(Citation: Volexity)<br><br>Linux has commands such as `parted`, `lsblk`, `fdisk`,...</code> | <code>Adversaries may attempt to identify the primary user, currently logged in user, set of users that commonly uses a system, or whether a user is actively using the system. They may do this, for example, by retrieving account usernames or by using [OS Credential Dumping](https://attack.mitre.org/techniques/T1003). The information may be collected in a number of different ways using other Discovery techniques, because user and username details are prevalent throughout a system and include running process ownership, file/directory ownership, session information, and system logs. Adversaries may use the information from [System Owner/User Discovery](https://attack.mitre.org/techniques/T1033) during automated discovery to shape follow-on behaviors, including whether or not the adversary fully infects the target and/or attempts specific actions.<br><br>Various utilities and commands may acquire this information, including <code>whoami</code>. In macOS and Linux, the currently logged in user can be i...</code>       |
  | <code>Instruct: Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique.<br>Query: [iKitten](https://attack.mitre.org/software/S0278) saves itself with a leading "." so that it's hidden from users by default.(Citation: objsee mac malware 2017)</code>                                                                             | <code>Adversaries may set files and directories to be hidden to evade detection mechanisms. To prevent normal users from accidentally changing special files on a system, most operating systems have the concept of a ‘hidden’ file. These files don’t show up when a user browses the file system with a GUI or when using normal commands on the command line. Users must explicitly ask to show the hidden files either via a series of Graphical User Interface (GUI) prompts or with command line switches (<code>dir /a</code> for Windows and <code>ls –a</code> for Linux and macOS).<br><br>On Linux and Mac, users can mark specific files as hidden simply by putting a “.” as the first character in the file or folder name  (Citation: Sofacy Komplex Trojan) (Citation: Antiquated Mac Malware). Files and folders that start with a period, ‘.’, are by default hidden from being viewed in the Finder application and standard command-line utilities like “ls”. Users must specifically change settings to have these files viewa...</code>             | <code>Adversaries may inject malicious code into process via Extra Window Memory (EWM) in order to evade process-based defenses as well as possibly elevate privileges. EWM injection is a method of executing arbitrary code in the address space of a separate live process. <br><br>Before creating a window, graphical Windows-based processes must prescribe to or register a windows class, which stipulate appearance and behavior (via windows procedures, which are functions that handle input/output of data).(Citation: Microsoft Window Classes) Registration of new windows classes can include a request for up to 40 bytes of EWM to be appended to the allocated memory of each instance of that class. This EWM is intended to store data specific to that window and has specific application programming interface (API) functions to set and get its value. (Citation: Microsoft GetWindowLong function) (Citation: Microsoft SetWindowLong function)<br><br>Although small, the EWM is large enough to store a 32-bit pointer and is...</code> |
  | <code>Instruct: Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique.<br>Query: [Mustard Tempest](https://attack.mitre.org/groups/G1020) has acquired servers to host second-stage payloads that remain active for a period of either days, weeks, or months.(Citation: SentinelOne SocGholish Infrastructure November 2022)</code> | <code>Adversaries may buy, lease, rent, or obtain physical servers that can be used during targeting. Use of servers allows an adversary to stage, launch, and execute an operation. During post-compromise activity, adversaries may utilize servers for various tasks, such as watering hole operations in [Drive-by Compromise](https://attack.mitre.org/techniques/T1189), enabling [Phishing](https://attack.mitre.org/techniques/T1566) operations, or facilitating [Command and Control](https://attack.mitre.org/tactics/TA0011). Instead of compromising a third-party [Server](https://attack.mitre.org/techniques/T1584/004) or renting a [Virtual Private Server](https://attack.mitre.org/techniques/T1583/003), adversaries may opt to configure and run their own servers in support of operations. Free trial periods of cloud servers may also be abused.(Citation: Free Trial PurpleUrchin)(Citation: Freejacked) <br><br>Adversaries may only need a lightweight setup if most of their activities will take place using online i...</code>             | <code>Adversaries may inject malicious code into process via Extra Window Memory (EWM) in order to evade process-based defenses as well as possibly elevate privileges. EWM injection is a method of executing arbitrary code in the address space of a separate live process. <br><br>Before creating a window, graphical Windows-based processes must prescribe to or register a windows class, which stipulate appearance and behavior (via windows procedures, which are functions that handle input/output of data).(Citation: Microsoft Window Classes) Registration of new windows classes can include a request for up to 40 bytes of EWM to be appended to the allocated memory of each instance of that class. This EWM is intended to store data specific to that window and has specific application programming interface (API) functions to set and get its value. (Citation: Microsoft GetWindowLong function) (Citation: Microsoft SetWindowLong function)<br><br>Although small, the EWM is large enough to store a 32-bit pointer and is...</code> |
* Loss: [<code>MultipleNegativesRankingLoss</code>](https://sbert.net/docs/package_reference/sentence_transformer/losses.html#multiplenegativesrankingloss) with these parameters:
  ```json
  {
      "scale": 20.0,
      "similarity_fct": "cos_sim",
      "gather_across_devices": false
  }
  ```

### Evaluation Dataset

#### Unnamed Dataset

* Size: 1,602 evaluation samples
* Columns: <code>anchor</code>, <code>positive</code>, and <code>negative</code>
* Approximate statistics based on the first 1000 samples:
  |         | anchor                                                                              | positive                                                                             | negative                                                                             |
  |:--------|:------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------|
  | type    | string                                                                              | string                                                                               | string                                                                               |
  | details | <ul><li>min: 53 tokens</li><li>mean: 79.81 tokens</li><li>max: 309 tokens</li></ul> | <ul><li>min: 34 tokens</li><li>mean: 336.04 tokens</li><li>max: 982 tokens</li></ul> | <ul><li>min: 94 tokens</li><li>mean: 422.54 tokens</li><li>max: 526 tokens</li></ul> |
* Samples:
  | anchor                                                                                                                                                                                                                                                                                                 | positive                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | negative                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
  |:-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
  | <code>Instruct: Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique.<br>Query: [StrifeWater](https://attack.mitre.org/software/S1034) can download updates and auxiliary modules.(Citation: Cybereason StrifeWater Feb 2022)</code>                               | <code>Adversaries may transfer tools or other files from an external system into a compromised environment. Tools or files may be copied from an external adversary-controlled system to the victim network through the command and control channel or through alternate protocols such as [ftp](https://attack.mitre.org/software/S0095). Once present, adversaries may also transfer/spread tools between victim devices within a compromised environment (i.e. [Lateral Tool Transfer](https://attack.mitre.org/techniques/T1570)). <br><br>On Windows, adversaries may use various utilities to download tools, such as `copy`, `finger`, [certutil](https://attack.mitre.org/software/S0160), and [PowerShell](https://attack.mitre.org/techniques/T1059/001) commands such as <code>IEX(New-Object Net.WebClient).downloadString()</code> and <code>Invoke-WebRequest</code>. On Linux and macOS systems, a variety of utilities also exist, such as `curl`, `scp`, `sftp`, `tftp`, `rsync`, `finger`, and `wget`.(Citation: t1105_lolbas)  A ...</code> | <code>Adversaries may attach filters to a network socket to monitor then activate backdoors used for persistence or command and control. With elevated permissions, adversaries can use features such as the `libpcap` library to open sockets and install filters to allow or disallow certain types of data to come through the socket. The filter may apply to all traffic passing through the specified network interface (or every interface if not specified). When the network interface receives a packet matching the filter criteria, additional actions can be triggered on the host, such as activation of a reverse shell.<br><br>To establish a connection, an adversary sends a crafted packet to the targeted host that matches the installed filter criteria.(Citation: haking9 libpcap network sniffing) Adversaries have used these socket filters to trigger the installation of implants, conduct ping backs, and to invoke command shells. Communication with these socket filters may also be used in conjunction with [Proto...</code>       |
  | <code>Instruct: Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique.<br>Query: [Unknown Logger](https://attack.mitre.org/software/S0130) is capable of stealing usernames and passwords from browsers on the victim machine.(Citation: Forcepoint Monsoon)</code> | <code>Adversaries may acquire credentials from web browsers by reading files specific to the target browser.(Citation: Talos Olympic Destroyer 2018) Web browsers commonly save credentials such as website usernames and passwords so that they do not need to be entered manually in the future. Web browsers typically store the credentials in an encrypted format within a credential store; however, methods exist to extract plaintext credentials from web browsers.<br><br>For example, on Windows systems, encrypted credentials may be obtained from Google Chrome by reading a database file, <code>AppData\Local\Google\Chrome\User Data\Default\Login Data</code> and executing a SQL query: <code>SELECT action_url, username_value, password_value FROM logins;</code>. The plaintext password can then be obtained by passing the encrypted credentials to the Windows API function <code>CryptUnprotectData</code>, which uses the victim’s cached logon credentials as the decryption key.(Citation: Microsoft CryptUnprotectData...</code> | <code>Adversaries may inject malicious code into process via Extra Window Memory (EWM) in order to evade process-based defenses as well as possibly elevate privileges. EWM injection is a method of executing arbitrary code in the address space of a separate live process. <br><br>Before creating a window, graphical Windows-based processes must prescribe to or register a windows class, which stipulate appearance and behavior (via windows procedures, which are functions that handle input/output of data).(Citation: Microsoft Window Classes) Registration of new windows classes can include a request for up to 40 bytes of EWM to be appended to the allocated memory of each instance of that class. This EWM is intended to store data specific to that window and has specific application programming interface (API) functions to set and get its value. (Citation: Microsoft GetWindowLong function) (Citation: Microsoft SetWindowLong function)<br><br>Although small, the EWM is large enough to store a 32-bit pointer and is...</code> |
  | <code>Instruct: Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique.<br>Query: [Suckfly](https://attack.mitre.org/groups/G0039) has used stolen certificates to sign its malware.(Citation: Symantec Suckfly March 2016)</code>                                   | <code>Adversaries may create, acquire, or steal code signing materials to sign their malware or tools. Code signing provides a level of authenticity on a binary from the developer and a guarantee that the binary has not been tampered with. (Citation: Wikipedia Code Signing) The certificates used during an operation may be created, acquired, or stolen by the adversary. (Citation: Securelist Digital Certificates) (Citation: Symantec Digital Certificates) Unlike [Invalid Code Signature](https://attack.mitre.org/techniques/T1036/001), this activity will result in a valid signature.<br><br>Code signing to verify software on first run can be used on modern Windows and macOS systems. It is not used on Linux due to the decentralized nature of the platform. (Citation: Wikipedia Code Signing)(Citation: EclecticLightChecksonEXECodeSigning)<br><br>Code signing certificates may be used to bypass security policies that require signed code to execute on a system. </code>                                                     | <code>Adversaries may inject malicious code into process via Extra Window Memory (EWM) in order to evade process-based defenses as well as possibly elevate privileges. EWM injection is a method of executing arbitrary code in the address space of a separate live process. <br><br>Before creating a window, graphical Windows-based processes must prescribe to or register a windows class, which stipulate appearance and behavior (via windows procedures, which are functions that handle input/output of data).(Citation: Microsoft Window Classes) Registration of new windows classes can include a request for up to 40 bytes of EWM to be appended to the allocated memory of each instance of that class. This EWM is intended to store data specific to that window and has specific application programming interface (API) functions to set and get its value. (Citation: Microsoft GetWindowLong function) (Citation: Microsoft SetWindowLong function)<br><br>Although small, the EWM is large enough to store a 32-bit pointer and is...</code> |
* Loss: [<code>MultipleNegativesRankingLoss</code>](https://sbert.net/docs/package_reference/sentence_transformer/losses.html#multiplenegativesrankingloss) with these parameters:
  ```json
  {
      "scale": 20.0,
      "similarity_fct": "cos_sim",
      "gather_across_devices": false
  }
  ```

### Training Hyperparameters
#### Non-Default Hyperparameters

- `eval_strategy`: steps
- `per_device_train_batch_size`: 16
- `per_device_eval_batch_size`: 16
- `num_train_epochs`: 10
- `warmup_ratio`: 0.1
- `warmup_steps`: 0.1
- `fp16`: True
- `batch_sampler`: no_duplicates

#### All Hyperparameters
<details><summary>Click to expand</summary>

- `do_predict`: False
- `eval_strategy`: steps
- `prediction_loss_only`: True
- `per_device_train_batch_size`: 16
- `per_device_eval_batch_size`: 16
- `gradient_accumulation_steps`: 1
- `eval_accumulation_steps`: None
- `torch_empty_cache_steps`: None
- `learning_rate`: 5e-05
- `weight_decay`: 0.0
- `adam_beta1`: 0.9
- `adam_beta2`: 0.999
- `adam_epsilon`: 1e-08
- `max_grad_norm`: 1.0
- `num_train_epochs`: 10
- `max_steps`: -1
- `lr_scheduler_type`: linear
- `lr_scheduler_kwargs`: None
- `warmup_ratio`: 0.1
- `warmup_steps`: 0.1
- `log_level`: passive
- `log_level_replica`: warning
- `log_on_each_node`: True
- `logging_nan_inf_filter`: True
- `save_safetensors`: True
- `save_on_each_node`: False
- `save_only_model`: False
- `restore_callback_states_from_checkpoint`: False
- `use_cpu`: False
- `seed`: 42
- `data_seed`: None
- `bf16`: False
- `fp16`: True
- `bf16_full_eval`: False
- `fp16_full_eval`: False
- `tf32`: None
- `local_rank`: -1
- `ddp_backend`: None
- `debug`: []
- `dataloader_drop_last`: False
- `dataloader_num_workers`: 0
- `dataloader_prefetch_factor`: None
- `disable_tqdm`: False
- `remove_unused_columns`: True
- `label_names`: None
- `load_best_model_at_end`: False
- `ignore_data_skip`: False
- `fsdp`: []
- `fsdp_config`: {'min_num_params': 0, 'xla': False, 'xla_fsdp_v2': False, 'xla_fsdp_grad_ckpt': False}
- `accelerator_config`: {'split_batches': False, 'dispatch_batches': None, 'even_batches': True, 'use_seedable_sampler': True, 'non_blocking': False, 'gradient_accumulation_kwargs': None}
- `parallelism_config`: None
- `deepspeed`: None
- `label_smoothing_factor`: 0.0
- `optim`: adamw_torch_fused
- `optim_args`: None
- `group_by_length`: False
- `length_column_name`: length
- `project`: huggingface
- `trackio_space_id`: trackio
- `ddp_find_unused_parameters`: None
- `ddp_bucket_cap_mb`: None
- `ddp_broadcast_buffers`: False
- `dataloader_pin_memory`: True
- `dataloader_persistent_workers`: False
- `skip_memory_metrics`: True
- `push_to_hub`: False
- `resume_from_checkpoint`: None
- `hub_model_id`: None
- `hub_strategy`: every_save
- `hub_private_repo`: None
- `hub_always_push`: False
- `hub_revision`: None
- `gradient_checkpointing`: False
- `gradient_checkpointing_kwargs`: None
- `include_for_metrics`: []
- `eval_do_concat_batches`: True
- `auto_find_batch_size`: False
- `full_determinism`: False
- `ddp_timeout`: 1800
- `torch_compile`: False
- `torch_compile_backend`: None
- `torch_compile_mode`: None
- `include_num_input_tokens_seen`: no
- `neftune_noise_alpha`: None
- `optim_target_modules`: None
- `batch_eval_metrics`: False
- `eval_on_start`: False
- `use_liger_kernel`: False
- `liger_kernel_config`: None
- `eval_use_gather_object`: False
- `average_tokens_across_devices`: True
- `use_cache`: False
- `prompts`: None
- `batch_sampler`: no_duplicates
- `multi_dataset_batch_sampler`: proportional
- `router_mapping`: {}
- `learning_rate_mapping`: {}

</details>

### Training Logs
| Epoch  | Step | Training Loss | Validation Loss | mitre-val_cosine_accuracy |
|:------:|:----:|:-------------:|:---------------:|:-------------------------:|
| 0.1248 | 100  | 1.0584        | 0.1174          | 0.9775                    |
| 0.2497 | 200  | 0.4302        | 0.0594          | 0.9888                    |
| 0.3745 | 300  | 0.217         | 0.0405          | 0.9906                    |
| 0.4994 | 400  | 0.1401        | 0.0300          | 0.9925                    |
| 0.6242 | 500  | 0.105         | 0.0253          | 0.9938                    |
| 0.7491 | 600  | 0.0624        | 0.0255          | 0.9944                    |
| 0.8739 | 700  | 0.0551        | 0.0241          | 0.9925                    |
| 0.9988 | 800  | 0.0346        | 0.0238          | 0.9925                    |
| 1.1236 | 900  | 0.2861        | 0.0194          | 0.9963                    |
| 1.2484 | 1000 | 0.156         | 0.0188          | 0.9963                    |
| 1.3733 | 1100 | 0.0778        | 0.0166          | 0.9969                    |
| 1.4981 | 1200 | 0.0745        | 0.0192          | 0.9950                    |
| 1.6230 | 1300 | 0.069         | 0.0169          | 0.9956                    |
| 1.7478 | 1400 | 0.0353        | 0.0194          | 0.9969                    |
| 1.8727 | 1500 | 0.0722        | 0.0172          | 0.9963                    |
| 1.9975 | 1600 | 0.0165        | 0.0146          | 0.9975                    |
| 2.1223 | 1700 | 0.1665        | 0.0135          | 0.9988                    |
| 2.2472 | 1800 | 0.1148        | 0.0162          | 0.9975                    |
| 2.3720 | 1900 | 0.0589        | 0.0124          | 0.9981                    |
| 2.4969 | 2000 | 0.0488        | 0.0114          | 0.9988                    |
| 2.6217 | 2100 | 0.048         | 0.0118          | 0.9975                    |
| 2.7466 | 2200 | 0.0369        | 0.0116          | 0.9988                    |
| 2.8714 | 2300 | 0.0114        | 0.0113          | 0.9988                    |
| 2.9963 | 2400 | 0.0084        | 0.0114          | 0.9988                    |
| 3.1211 | 2500 | 0.0943        | 0.0136          | 0.9981                    |
| 3.2459 | 2600 | 0.0558        | 0.0130          | 0.9981                    |
| 3.3708 | 2700 | 0.0716        | 0.0112          | 0.9975                    |
| 3.4956 | 2800 | 0.0541        | 0.0112          | 0.9981                    |
| 3.6205 | 2900 | 0.0308        | 0.0117          | 0.9981                    |
| 3.7453 | 3000 | 0.0362        | 0.0101          | 0.9981                    |
| 3.8702 | 3100 | 0.0045        | 0.0115          | 0.9981                    |
| 3.9950 | 3200 | 0.0242        | 0.0113          | 0.9981                    |
| 4.1199 | 3300 | 0.0792        | 0.0113          | 0.9988                    |
| 4.2447 | 3400 | 0.0572        | 0.0118          | 0.9975                    |
| 4.3695 | 3500 | 0.032         | 0.0103          | 0.9981                    |
| 4.4944 | 3600 | 0.0191        | 0.0098          | 0.9994                    |
| 4.6192 | 3700 | 0.0419        | 0.0092          | 0.9994                    |
| 4.7441 | 3800 | 0.051         | 0.0098          | 0.9994                    |
| 4.8689 | 3900 | 0.0481        | 0.0122          | 0.9975                    |
| 4.9938 | 4000 | 0.0067        | 0.0143          | 0.9981                    |
| 5.1186 | 4100 | 0.0647        | 0.0109          | 0.9994                    |
| 5.2434 | 4200 | 0.0511        | 0.0131          | 0.9988                    |
| 5.3683 | 4300 | 0.0348        | 0.0105          | 0.9981                    |
| 5.4931 | 4400 | 0.0203        | 0.0117          | 0.9975                    |
| 5.6180 | 4500 | 0.0312        | 0.0132          | 0.9975                    |
| 5.7428 | 4600 | 0.0275        | 0.0097          | 0.9981                    |
| 5.8677 | 4700 | 0.0081        | 0.0092          | 0.9981                    |
| 5.9925 | 4800 | 0.0159        | 0.0097          | 0.9975                    |
| 6.1174 | 4900 | 0.05          | 0.0095          | 0.9994                    |
| 6.2422 | 5000 | 0.052         | 0.0092          | 0.9994                    |
| 6.3670 | 5100 | 0.0401        | 0.0097          | 0.9981                    |
| 6.4919 | 5200 | 0.0196        | 0.0090          | 0.9981                    |
| 6.6167 | 5300 | 0.036         | 0.0091          | 0.9988                    |
| 6.7416 | 5400 | 0.0079        | 0.0087          | 0.9988                    |
| 6.8664 | 5500 | 0.0017        | 0.0088          | 0.9988                    |
| 6.9913 | 5600 | 0.0047        | 0.0087          | 0.9988                    |
| 7.1161 | 5700 | 0.0403        | 0.0082          | 0.9994                    |
| 7.2409 | 5800 | 0.0393        | 0.0085          | 0.9988                    |
| 7.3658 | 5900 | 0.0188        | 0.0087          | 0.9988                    |
| 7.4906 | 6000 | 0.054         | 0.0087          | 0.9988                    |
| 7.6155 | 6100 | 0.0135        | 0.0076          | 0.9988                    |
| 7.7403 | 6200 | 0.0141        | 0.0084          | 0.9988                    |
| 7.8652 | 6300 | 0.0093        | 0.0082          | 0.9988                    |
| 7.9900 | 6400 | 0.0041        | 0.0080          | 0.9988                    |
| 8.1149 | 6500 | 0.0336        | 0.0083          | 0.9988                    |
| 8.2397 | 6600 | 0.051         | 0.0085          | 0.9988                    |
| 8.3645 | 6700 | 0.0271        | 0.0086          | 0.9988                    |
| 8.4894 | 6800 | 0.0262        | 0.0089          | 0.9988                    |
| 8.6142 | 6900 | 0.0129        | 0.0085          | 0.9988                    |
| 8.7391 | 7000 | 0.0117        | 0.0085          | 0.9994                    |
| 8.8639 | 7100 | 0.0058        | 0.0086          | 0.9988                    |
| 8.9888 | 7200 | 0.0034        | 0.0085          | 0.9994                    |
| 9.1136 | 7300 | 0.04          | 0.0086          | 0.9994                    |
| 9.2385 | 7400 | 0.0235        | 0.0088          | 0.9988                    |
| 9.3633 | 7500 | 0.0071        | 0.0090          | 0.9988                    |
| 9.4881 | 7600 | 0.0199        | 0.0088          | 0.9988                    |
| 9.6130 | 7700 | 0.0355        | 0.0088          | 0.9988                    |
| 9.7378 | 7800 | 0.0205        | 0.0088          | 0.9988                    |
| 9.8627 | 7900 | 0.0095        | 0.0088          | 0.9988                    |
| 9.9875 | 8000 | 0.0056        | 0.0088          | 0.9988                    |


### Framework Versions
- Python: 3.10.19
- Sentence Transformers: 5.2.0
- Transformers: 5.0.0.dev0
- PyTorch: 2.10.0.dev20250926+cu128
- Accelerate: 1.11.0
- Datasets: 4.4.1
- Tokenizers: 0.22.1

## Citation

### BibTeX

#### Sentence Transformers
```bibtex
@inproceedings{reimers-2019-sentence-bert,
    title = "Sentence-BERT: Sentence Embeddings using Siamese BERT-Networks",
    author = "Reimers, Nils and Gurevych, Iryna",
    booktitle = "Proceedings of the 2019 Conference on Empirical Methods in Natural Language Processing",
    month = "11",
    year = "2019",
    publisher = "Association for Computational Linguistics",
    url = "https://arxiv.org/abs/1908.10084",
}
```

#### MultipleNegativesRankingLoss
```bibtex
@misc{henderson2017efficient,
    title={Efficient Natural Language Response Suggestion for Smart Reply},
    author={Matthew Henderson and Rami Al-Rfou and Brian Strope and Yun-hsuan Sung and Laszlo Lukacs and Ruiqi Guo and Sanjiv Kumar and Balint Miklos and Ray Kurzweil},
    year={2017},
    eprint={1705.00652},
    archivePrefix={arXiv},
    primaryClass={cs.CL}
}
```

<!--
## Glossary

*Clearly define terms in order to be accessible across audiences.*
-->

<!--
## Model Card Authors

*Lists the people who create the model card, providing recognition and accountability for the detailed work that goes into its construction.*
-->

<!--
## Model Card Contact

*Provides a way for people who have updates to the Model Card, suggestions, or questions, to contact the Model Card authors.*
-->