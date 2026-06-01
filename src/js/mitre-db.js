
const MITRE_DB = [

    { pattern: /nmap|masscan|zmap|unicorn|xmas.?scan|null.?scan|fin.?scan|syn.?scan|port.?scan|scan.?detect|os.?detect|version.?scan|service.?detect|shodan|censys|fofa/i,
      tid: "T1595", name: "Active Scanning", tactic: "Reconnaissance", tacticClass: "tactic-recon" },

    { pattern: /nikto|openvas|nessus|acunetix|burp.?scan|w3af|skipfish|golismero|vega.?scan|vuln.?scan|qualys/i,
      tid: "T1595.002", name: "Vulnerability Scanning", tactic: "Reconnaissance", tacticClass: "tactic-recon" },

    { pattern: /host.?enum|banner.?grab|http.?banner|smtp.?banner|ftp.?banner|ssh.?banner|os.?fingerprint|ttl.?fingerprint/i,
      tid: "T1592", name: "Gather Victim Host Information", tactic: "Reconnaissance", tacticClass: "tactic-recon" },

    { pattern: /network.?scan|subnet.?scan|ip.?range.?scan|ping.?sweep|icmp.?sweep|arp.?sweep|traceroute|whois.?lookup/i,
      tid: "T1590", name: "Gather Victim Network Information", tactic: "Reconnaissance", tacticClass: "tactic-recon" },

    { pattern: /dns.?recon|dns.?enum|dnsenum|dnsrecon|zone.?transfer|axfr|ixfr|dns.?brute|subfinder|amass|fierce/i,
      tid: "T1596", name: "Search Open Technical Databases", tactic: "Reconnaissance", tacticClass: "tactic-recon" },

    { pattern: /credential.?harvest|evilginx|modlishka|muraena|phish.?kit|fake.?login|spoof.?page/i,
      tid: "T1598", name: "Phishing for Information", tactic: "Reconnaissance", tacticClass: "tactic-recon" },

    { pattern: /bulletproof|fast.?flux|domain.?fronting|domain.?shadow|typosquat|homoglyph/i,
      tid: "T1583", name: "Acquire Infrastructure", tactic: "Resource Development", tacticClass: "tactic-recon" },

    { pattern: /watering.?hole|strategic.?web|compromised.?site|injected.?iframe|drive.?by/i,
      tid: "T1584", name: "Compromise Infrastructure", tactic: "Resource Development", tacticClass: "tactic-recon" },

    { pattern: /msfvenom|veil.?evasion|shellter|covenant|havoc|sliver|brute.?ratel|custom.?implant/i,
      tid: "T1587", name: "Develop Capabilities", tactic: "Resource Development", tacticClass: "tactic-recon" },

    { pattern: /exploit|rce|remote.?code.?exec|cve-\d{4}|webshell|web.?shell|sqli|sql.?inject|union.?select|xss|cross.?site|lfi|rfi|path.?travers|directory.?travers|file.?inclus|log4j|log4shell|spring4shell|proxyshell|proxylogon|zerologon|eternalblue|bluekeep/i,
      tid: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access", tacticClass: "tactic-initial" },

    { pattern: /malicious.?attach|macro.?enable|office.?macro|vba.?macro|xlm.?macro|maldoc|rtf.?exploit|pdf.?exploit|ole.?exploit/i,
      tid: "T1566.001", name: "Spearphishing Attachment", tactic: "Initial Access", tacticClass: "tactic-initial" },

    { pattern: /spearphish|phish|gophish|evilginx|fake.?url|malicious.?url|redirect.?phish/i,
      tid: "T1566.002", name: "Spearphishing Link", tactic: "Initial Access", tacticClass: "tactic-initial" },

    { pattern: /vpn.?auth|citrix.?login|pulse.?secure|fortivpn|anyconnect|rdweb|webvpn|external.?rdp|exposed.?rdp/i,
      tid: "T1133", name: "External Remote Services", tactic: "Initial Access", tacticClass: "tactic-initial" },

    { pattern: /valid.?account|stolen.?cred|credential.?reuse|account.?takeover|default.?cred|admin.?default/i,
      tid: "T1078", name: "Valid Accounts", tactic: "Initial Access", tacticClass: "tactic-initial" },

    { pattern: /supply.?chain|third.?party|msp.?access|vendor.?access|trusted.?relationship/i,
      tid: "T1199", name: "Trusted Relationship", tactic: "Initial Access", tacticClass: "tactic-initial" },

    { pattern: /powershell|psh\b|ps1\b|invoke.?expression|iex\b|encoded.?command|bypass.?execution|downloadstring|invoke.?mimikatz|empire.?ps/i,
      tid: "T1059.001", name: "PowerShell", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /cmd\.exe|command\.com|comspec|shell\.exec|system32\\cmd|wscript|cscript|batch.?script|\.bat\b|\.cmd\b/i,
      tid: "T1059.003", name: "Windows Command Shell", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /bash.?exec|sh\s+-c|bin\/bash|bin\/sh|shell.?injection|shell.?spawn|reverse.?bash|curl.?\|.?bash|wget.?\|.?sh/i,
      tid: "T1059.004", name: "Unix Shell", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /python.?exec|python.?payload|py2exe|pyinstaller|python.?c\s+import|exec\(base64|python.?reverse/i,
      tid: "T1059.006", name: "Python", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /wscript.?js|cscript.?js|node.?exec|js.?payload|\.jse?\b|jscript|javascript.?exec/i,
      tid: "T1059.007", name: "JavaScript", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /shellcode|metasploit|msfvenom|stage.?payload|stageless|heap.?spray|rop.?chain|jit.?spray|use.?after.?free|type.?confusion/i,
      tid: "T1203", name: "Exploitation for Client Execution", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /psexec|wmiexec|smbexec|dcom.?exec|winrm.?exec|ansible.?exec|puppet.?exec|chef.?exec|sccm.?deploy/i,
      tid: "T1072", name: "Software Deployment Tools", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /wmic\b|wmi.?query|win32_process|wmi.?exec|wmi.?subscribe|wmi.?persist|invoke.?wmimethod/i,
      tid: "T1047", name: "Windows Management Instrumentation", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /schtask|scheduled.?task|at\.exe|crontab|cron\.d|systemd.?timer|launchd|launchagent|launchdaemon/i,
      tid: "T1053", name: "Scheduled Task/Job", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /sc\.exe|service.?install|service.?create|new.?service|evil.?service|service.?persist/i,
      tid: "T1569", name: "System Services", tactic: "Execution", tacticClass: "tactic-exec" },

    { pattern: /webshell|web.?shell|chopper|weevely|c99\.php|r57\.php|ice.?sword|ant.?sword|behinder|godzilla.?shell/i,
      tid: "T1505.003", name: "Web Shell", tactic: "Persistence", tacticClass: "tactic-persist" },

    { pattern: /run.?key|hkcu\\software\\microsoft\\windows\\currentversion\\run|hklm\\software\\microsoft\\windows\\currentversion\\run|registry.?persist|reg.?add.*run/i,
      tid: "T1547.001", name: "Registry Run Keys / Startup Folder", tactic: "Persistence", tacticClass: "tactic-persist" },

    { pattern: /malicious.?service|service.?hijack|service.?dll|svchost.?abuse|service.?binary/i,
      tid: "T1543.003", name: "Windows Service", tactic: "Persistence", tacticClass: "tactic-persist" },

    { pattern: /wmi.?subscription|event.?trigger|com.?hijack|ifeo|image.?file.?exec|appcert.?dll|appinit.?dll/i,
      tid: "T1546", name: "Event Triggered Execution", tactic: "Persistence", tacticClass: "tactic-persist" },

    { pattern: /net.?user.?\/add|useradd|adduser|create.?account|new.?admin.?account|shadow.?account/i,
      tid: "T1136", name: "Create Account", tactic: "Persistence", tacticClass: "tactic-persist" },

    { pattern: /bitsadmin|bits.?job|start.?bits|bitstransfer|bits.?download/i,
      tid: "T1197", name: "BITS Jobs", tactic: "Persistence", tacticClass: "tactic-persist" },

    { pattern: /logon.?script|gpo.?script|startup.?script|profile.?script|\.bashrc|\.bash_profile|\/etc\/profile|rc\.local/i,
      tid: "T1037", name: "Boot/Logon Initialization Scripts", tactic: "Persistence", tacticClass: "tactic-persist" },

    { pattern: /uac.?bypass|eventvwr|fodhelper|computerdefaults|sdclt|wsreset|cmstp|uac.?exploit/i,
      tid: "T1548", name: "Abuse Elevation Control Mechanism", tactic: "Privilege Escalation", tacticClass: "tactic-priv" },

    { pattern: /local.?privesc|kernel.?exploit|dirty.?cow|dirty.?pipe|polkit|pkexec|sudo.?exploit|suid.?exploit|sudo.?bypass/i,
      tid: "T1068", name: "Exploitation for Privilege Escalation", tactic: "Privilege Escalation", tacticClass: "tactic-priv" },

    { pattern: /process.?inject|dll.?inject|thread.?inject|hollowing|reflective.?load|shellcode.?inject|mavinject|atom.?bombing|extra.?window/i,
      tid: "T1055", name: "Process Injection", tactic: "Privilege Escalation", tacticClass: "tactic-priv" },

    { pattern: /token.?imperson|token.?steal|runas|make.?token|create.?token|impersonat|seimpersonat/i,
      tid: "T1134", name: "Access Token Manipulation", tactic: "Privilege Escalation", tacticClass: "tactic-priv" },

    { pattern: /container.?escape|docker.?escape|namespace.?escape|cgroup.?escape|privileged.?container|cap.?sys.?admin/i,
      tid: "T1611", name: "Escape to Host", tactic: "Privilege Escalation", tacticClass: "tactic-priv" },

    { pattern: /obfuscat|encode|base64|pack|encrypt.?payload|bypass.?av|av.?bypass|amsi|edr.?bypass/i,
      tid: "T1027", name: "Obfuscated Files or Information", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /disable.?defender|stop.?antivirus|tamper.?protection|disable.?firewall|netsh.?firewall|disable.?wdav|kill.?av|stop.?mssecflt/i,
      tid: "T1562.001", name: "Disable or Modify Tools", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /disable.?logging|clear.?eventlog|wevtutil|auditpol|disable.?audit|event.?log.?clear|security.?log.?clear/i,
      tid: "T1562.002", name: "Disable Windows Event Logging", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /timestomp|log.?wipe|history.?delete|shred.?log|secure.?delete|artifact.?remov|prefetch.?delete|mft.?tamper/i,
      tid: "T1070", name: "Indicator Removal on Host", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /masquerad|process.?spoof|binary.?rename|fake.?process|lolbin|living.?off.?land|lolbas|certutil.?download|mshta.?exec|regsvr32.?exec|rundll32.?exec|msiexec.?exec|installutil/i,
      tid: "T1036", name: "Masquerading", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /certutil.?\-urlcache|certutil.?\-decode|mshta.?http|regsvr32.?\/s|rundll32.?javascript|installutil.?\/logfile|cmstp.?\/s|msiexec.?\/q|wmic.?\/format/i,
      tid: "T1218", name: "System Binary Proxy Execution", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /certutil.?\-decode|expand.?\-f|mshta.?vbscript|base64.?encoded.?exe|xor.?encoded/i,
      tid: "T1140", name: "Deobfuscate/Decode Files or Information", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /self.?signed.?cert|code.?sign.?spoof|cert.?steal|authenticode|sigcheck|disable.?uac/i,
      tid: "T1553", name: "Subvert Trust Controls", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /reg.?add|reg.?delete|reg.?import|registry.?modif|regedit.?silent|reg.?hive|disable.?regedit/i,
      tid: "T1112", name: "Modify Registry", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /reflective.?dll|reflective.?pe|load.?pe.?memory|memory.?module|pe.?inject|donut.?loader|pe.?sideload/i,
      tid: "T1620", name: "Reflective Code Loading", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /dll.?hijack|dll.?side.?load|dll.?search.?order|phantom.?dll|dll.?planting|dll.?proxying/i,
      tid: "T1574", name: "Hijack Execution Flow", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /sandbox.?detect|vm.?detect|vmware.?detect|virtualbox.?detect|anti.?debug|anti.?analysis|sleep.?evasion|time.?bomb/i,
      tid: "T1497", name: "Virtualization/Sandbox Evasion", tactic: "Defense Evasion", tacticClass: "tactic-defense" },

    { pattern: /lsass.?dump|lsass.?access|procdump.?lsass|sekurlsa|wce\.exe|fgdump|pwdump|cachedump/i,
      tid: "T1003.001", name: "LSASS Memory", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /credential.?dump|sam.?dump|ntds\.dit|hashdump|mimikatz|rubeus|impacket.?secret/i,
      tid: "T1003", name: "OS Credential Dumping", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /brute.?force|hydra|medusa|crowbar|spray|password.?spray|password.?attack|login.?fail|auth.?fail|too.?many.?attempt/i,
      tid: "T1110", name: "Brute Force", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /password.?guess|dict.?attack|wordlist.?attack|common.?password|weak.?password/i,
      tid: "T1110.001", name: "Password Guessing", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /kerberoast|asrep.?roast|golden.?ticket|silver.?ticket|pass.?the.?ticket|overpass.?the.?hash|kerberos.?bruteforce|rubeus.?ticket|impacket.?kerberost/i,
      tid: "T1558", name: "Steal or Forge Kerberos Tickets", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /pass.?the.?hash|pth\b|ntlm.?relay|ntlm.?pass|impacket.?smbclient|wmiexec.?hash|crackmapexec/i,
      tid: "T1550.002", name: "Pass the Hash", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /keylog|keystroke|keyboard.?hook|setwindowshookex|getasynckeystate|clipboard.?steal|clipboard.?monitor/i,
      tid: "T1056", name: "Input Capture", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /browser.?cred|chrome.?password|firefox.?password|keepass.?dump|credential.?manager|windows.?vault|lazagne/i,
      tid: "T1555", name: "Credentials from Password Stores", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /cookie.?steal|session.?hijack|cookie.?grab|cookie.?exfil|pass.?cookie|redline.?cookie/i,
      tid: "T1539", name: "Steal Web Session Cookie", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /oauth.?token.?steal|access.?token.?steal|bearer.?token.?exfil|jwt.?steal|api.?key.?steal/i,
      tid: "T1528", name: "Steal Application Access Token", tactic: "Credential Access", tacticClass: "tactic-priv" },

    { pattern: /systeminfo|whoami|hostname|uname.?\-a|ipconfig|ifconfig|ver\b|winver|os.?version|kernel.?version/i,
      tid: "T1082", name: "System Information Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /dir.?recurse|tree.?listing|find.?type.?f|enum.?files|ls.?la|file.?enum|directory.?list/i,
      tid: "T1083", name: "File and Directory Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /tasklist|ps.?aux|proclist|get.?process|enum.?process|process.?list|pgrep/i,
      tid: "T1057", name: "Process Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /netstat|ss.?\-tulnp|network.?connection|active.?connection|socket.?enum|lsof.?\-i/i,
      tid: "T1049", name: "System Network Connections Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /net.?view|arp.?\-a|ping.?sweep|nbtscan|nbtstat|network.?discovery|broadcast.?query/i,
      tid: "T1018", name: "Remote System Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /net.?user|net.?group|get.?localuser|enum.?user|ldap.?enum|bloodhound|sharphound|adrecon|powerview/i,
      tid: "T1087", name: "Account Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /net.?localgroup|get.?adgroup|enum.?group|group.?enum|whoami.?\/groups|id\s*$/i,
      tid: "T1069", name: "Permission Groups Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /smb.?enum|smb.?scan|net.?share|netbios|nbns|wpad|smbclient.?\-L|smbmap|enum4linux/i,
      tid: "T1135", name: "Network Share Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /password.?policy|account.?policy|net.?accounts|get.?addefaultdomainpasswordpolicy/i,
      tid: "T1201", name: "Password Policy Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /route.?print|arp.?table|dns.?config|resolv.?conf|ipconfig.?\/all|netsh.?int.?show/i,
      tid: "T1016", name: "System Network Configuration Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /service.?scan|port.?discover|service.?enum|banner.?scan|masscan.?service|nmap.?\-sV/i,
      tid: "T1046", name: "Network Service Scanning", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /aws.?enum|azure.?enum|gcp.?enum|cloud.?discovery|imds.?query|169\.254\.169\.254|metadata.?service/i,
      tid: "T1526", name: "Cloud Service Discovery", tactic: "Discovery", tacticClass: "tactic-discovery" },

    { pattern: /rdp|remote.?desktop|xrdp|mstsc|3389|rdp.?scan|rdp.?brute|rdp.?hijack/i,
      tid: "T1021.001", name: "Remote Desktop Protocol", tactic: "Lateral Movement", tacticClass: "tactic-lateral" },

    { pattern: /smb.?lateral|admin\$|ipc\$|c\$\b|psexec|smbexec|impacket.?smb|smb.?spray|smb.?relay/i,
      tid: "T1021.002", name: "SMB/Windows Admin Shares", tactic: "Lateral Movement", tacticClass: "tactic-lateral" },

    { pattern: /\bssh\b|sftp|22\/tcp|port.?22\b|ssh.?lateral|ssh.?tunnel.?lateral|authorized.?key.?add/i,
      tid: "T1021.004", name: "SSH", tactic: "Lateral Movement", tacticClass: "tactic-lateral" },

    { pattern: /winrm|wsman|invoke.?command.?remote|enter.?pssession|evil.?winrm/i,
      tid: "T1021.006", name: "Windows Remote Management", tactic: "Lateral Movement", tacticClass: "tactic-lateral" },

    { pattern: /pass.?the.?hash|overpass.?hash|pass.?the.?ticket|golden.?ticket|silver.?ticket|mimikatz|impacket/i,
      tid: "T1550", name: "Use Alternate Auth Material", tactic: "Lateral Movement", tacticClass: "tactic-lateral" },

    { pattern: /internal.?phish|lateral.?phish|org.?phish|intranet.?phish/i,
      tid: "T1534", name: "Internal Spearphishing", tactic: "Lateral Movement", tacticClass: "tactic-lateral" },

    { pattern: /certutil.?transfer|bitsadmin.?transfer|lateral.?upload|smb.?copy|wmi.?file.?copy|xcopy.?remote/i,
      tid: "T1570", name: "Lateral Tool Transfer", tactic: "Lateral Movement", tacticClass: "tactic-lateral" },

    { pattern: /7zip|winrar|tar.?czf|zip.?\-r|compress.?archive|rar.?archive|7z.?\-a|pack.?exfil/i,
      tid: "T1560", name: "Archive Collected Data", tactic: "Collection", tacticClass: "tactic-collection" },

    { pattern: /email.?collect|mail.?exfil|pst.?dump|ost.?dump|exchange.?export|thunderbird.?steal|mailbox.?access/i,
      tid: "T1114", name: "Email Collection", tactic: "Collection", tacticClass: "tactic-collection" },

    { pattern: /sharepoint.?dump|confluence.?dump|wiki.?scrape|jira.?export|git.?clone.?internal|svn.?dump/i,
      tid: "T1213", name: "Data from Information Repositories", tactic: "Collection", tacticClass: "tactic-collection" },

    { pattern: /file.?collect|document.?steal|sensitive.?file|robocopy.?exfil|find.?sensitive|grab.?files/i,
      tid: "T1005", name: "Data from Local System", tactic: "Collection", tacticClass: "tactic-collection" },

    { pattern: /share.?harvest|network.?share.?collect|smb.?crawl|smb.?harvest|unc.?path.?collect/i,
      tid: "T1039", name: "Data from Network Shared Drive", tactic: "Collection", tacticClass: "tactic-collection" },

    { pattern: /audio.?capture|mic.?record|sound.?record|voice.?capture|winmm.?record/i,
      tid: "T1123", name: "Audio Capture", tactic: "Collection", tacticClass: "tactic-collection" },

    { pattern: /video.?capture|webcam.?record|screen.?record|obs.?capture|rdp.?screen/i,
      tid: "T1125", name: "Video Capture", tactic: "Collection", tacticClass: "tactic-collection" },

    { pattern: /screenshot|screen.?capture|screengrab|printscreen|nircmd.?savescreenshot/i,
      tid: "T1113", name: "Screen Capture", tactic: "Collection", tacticClass: "tactic-collection" },

    { pattern: /cobalt.?strike|cobaltstrike|cs.?beacon|http.?beacon|https.?beacon|trojan|malware.?c2|rat\b|botnet|empire.?agent|metasploit.?session/i,
      tid: "T1071.001", name: "Web Protocols C2", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /dns.?tunnel|dns.?c2|iodine|dnscat|dns.?beacon|dns.?exfil.?c2|dns.?covert/i,
      tid: "T1071.004", name: "DNS C2", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /c2\b|command.?and.?control|command.?control|havoc.?c2|sliver.?c2|brute.?ratel|nighthawk|mythic.?c2/i,
      tid: "T1071", name: "Application Layer Protocol", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /socks.?proxy|tor\b|tor.?exit|onion.?proxy|vpn.?anonymi|proxy.?chain|reverse.?proxy.?c2/i,
      tid: "T1090", name: "Proxy", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /icmp.?tunnel|icmp.?c2|raw.?socket|tcp.?raw|udp.?c2|non.?standard.?protocol/i,
      tid: "T1095", name: "Non-Application Layer Protocol", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /dga\b|domain.?generat|fast.?flux|domain.?flux|nxdomain.?high|random.?domain/i,
      tid: "T1568", name: "Dynamic Resolution", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /pastebin.?c2|github.?c2|discord.?c2|telegram.?c2|twitter.?c2|dropbox.?c2|onedrive.?c2/i,
      tid: "T1102", name: "Web Service", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /tool.?download|wget.?payload|curl.?payload|certutil.?urlcache|bitsadmin.?download|dropper.?stage|payload.?deliver/i,
      tid: "T1105", name: "Ingress Tool Transfer", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /stage.?1|stage.?2|multi.?stage|dropper.?beacon|loader.?beacon|stager\b/i,
      tid: "T1104", name: "Multi-Stage Channels", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /encrypt.?c2|tls.?c2|ssl.?c2|ssl.?pinning|custom.?encrypt|rc4.?c2|aes.?beacon/i,
      tid: "T1573", name: "Encrypted Channel", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /teamviewer|anydesk|screenconnect|ngrok|nrat|remcos|quasar.?rat|asyncrat|nanocore|njrat|darkcomet|luminosity|revengerat/i,
      tid: "T1219", name: "Remote Access Software", tactic: "Command & Control", tacticClass: "tactic-c2" },

    { pattern: /exfil|data.?leak|ftp.?exfil|dns.?exfil|icmp.?exfil|smtp.?exfil|large.?upload|upload.?sensitive/i,
      tid: "T1048", name: "Exfiltration Over Alternative Protocol", tactic: "Exfiltration", tacticClass: "tactic-exfil" },

    { pattern: /exfil.?c2|data.?over.?beacon|exfil.?http|exfil.?https|beacon.?upload/i,
      tid: "T1041", name: "Exfiltration Over C2 Channel", tactic: "Exfiltration", tacticClass: "tactic-exfil" },

    { pattern: /exfil.?s3|exfil.?gdrive|exfil.?onedrive|exfil.?dropbox|exfil.?mega|rclone.?sync|azcopy.?upload/i,
      tid: "T1567", name: "Exfiltration to Cloud Storage", tactic: "Exfiltration", tacticClass: "tactic-exfil" },

    { pattern: /data.?cloud.?transfer|s3.?bucket.?upload|blob.?upload|azure.?storage.?exfil/i,
      tid: "T1537", name: "Transfer Data to Cloud Account", tactic: "Exfiltration", tacticClass: "tactic-exfil" },

    { pattern: /ransom|ransomware|locker|encrypt.?file|vssadmin.?delete|shadow.?copy.?delete|wbadmin.?delete|bcdedit.?recovery/i,
      tid: "T1486", name: "Data Encrypted for Impact", tactic: "Impact", tacticClass: "tactic-impact" },

    { pattern: /ddos|syn.?flood|udp.?flood|http.?flood|icmp.?flood|amplif|reflection.?attack|ntp.?amplif|dns.?amplif/i,
      tid: "T1498", name: "Network Denial of Service", tactic: "Impact", tacticClass: "tactic-impact" },

    { pattern: /dos\b|application.?dos|resource.?exhaust|fork.?bomb|cpu.?exhaust|memory.?exhaust|crash.?service/i,
      tid: "T1499", name: "Endpoint Denial of Service", tactic: "Impact", tacticClass: "tactic-impact" },

    { pattern: /wiper|data.?wipe|disk.?wipe|mbr.?wipe|format.?c|data.?destroy|overwrite.?disk|shamoon|notpetya/i,
      tid: "T1485", name: "Data Destruction", tactic: "Impact", tacticClass: "tactic-impact" },

    { pattern: /stop.?service|kill.?service|sc.?stop|service.?disable|taskkill.?av|kill.?process/i,
      tid: "T1489", name: "Service Stop", tactic: "Impact", tacticClass: "tactic-impact" },

    { pattern: /deface|web.?defac|index.?replace|homepage.?replace|zone.?h/i,
      tid: "T1491", name: "Defacement", tactic: "Impact", tacticClass: "tactic-impact" },

    { pattern: /cryptomine|miner\b|xmrig|monero|coinhive|cryptojack|stratum.?tcp|pool\.minexmr|coin.?hive/i,
      tid: "T1496", name: "Resource Hijacking", tactic: "Impact", tacticClass: "tactic-impact" },

    { pattern: /diskpart.?clean|dd.?if=\/dev\/zero|shred.?\-\w*z|disk.?erase|overwrite.?sector|destruct.?disk/i,
      tid: "T1561", name: "Disk Wipe", tactic: "Impact", tacticClass: "tactic-impact" },

];

/**
 * Returns the first matching MITRE ATT&CK entry for a given Suricata
 * alert signature string, or null if no pattern matches.
 *
 * @param  {string} signature  — alert.signature from an EVE JSON event
 * @returns {object|null}
 */
function mapToMitre(signature) {
    if (!signature) return null;
    for (const entry of MITRE_DB) {
        if (entry.pattern.test(signature)) return entry;
    }
    return null;
}
