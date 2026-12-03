# Snort Custom IDS Ruleset

Custom Snort Intrusion Detection System (IDS) rules for detecting ICMP activity, TCP SYN scans, service version probing, and HTTP TCP SYN floods.

## Included Rules (`rules/local.rules`)

| SID | Protocol | Target | Purpose | Threshold |
| :--- | :--- | :--- | :--- | :--- |
| `1000001` | `icmp` | `any any` | Basic ICMP connectivity / ping test | Every matching packet |
| `1000002` | `tcp` | `$HOME_NET any` | TCP SYN scan detection (`flags:S`) | 20 hits / 5s per source IP |
| `1000006` | `tcp` | `$HOME_NET [!22]` | Possible TCP service scan excluding SSH port 22 | 30 hits / 10s per source IP |
| `1000004` | `tcp` | `any 80` | TCP SYN flood on HTTP port 80 (`attempted-dos`) | 20 hits / 1s per source IP |

##
