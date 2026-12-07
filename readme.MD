# LDAP Nom Nom

*Quietly and anonymously bruteforce Active Directory usernames at insane speeds from Domain Controllers by (ab)using LDAP Ping requests (cLDAP)*

Looks for enabled normal user accounts. No Windows audit logs generated. High speed ~ up to 50K/sec per server - go way beyond that with multiple servers in parallel!

[![GitHub all releases](https://img.shields.io/github/downloads/lkarlslund/ldapnomnom/total)](https://github.com/lkarlslund/ldapnomnom/releases) ![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/lkarlslund/ldapnomnom/prerelease.yml?branch=main)

![Highspeed bruteforcing using generated usernames](bruteforce-50k.png)

- Auto-detects the domain from `USERDNSDOMAIN`, DNS search domains in `/etc/resolv.conf`, or the hostname FQDN suffix, validating candidates with AD DNS SRV records.
- Requires confirmation before using an auto-detected domain (defaults to No).
- With `--verbose`, resolves and displays the IP addresses of selected domain controllers; connections still use the controller hostnames
- Reads usernames to test from stdin (default) or file
- Outputs to stdout (default) or file
- Parallelized, multiple connections to multiple servers (defaults to 8 servers, 8 connections per server)
- Shows progressbar if you're using both input and output files
- Evasive maneuvers: Use --throttle 20 for a 20ms delay between each request (slows everything down to a crawl)
- Evasive maneuvers: Use --maxrequests 1000 to close connection and reconnect after 1000 requests in each connection (try to avoid detection based on traffic volume)

## Usage

### Installation

Download auto built binaries from [releases](https://github.com/lkarlslund/ldapnomnom/releases) or build and install with this Go command:

```go
go install github.com/lkarlslund/ldapnomnom@latest
```

### Command syntax

```bash
ldapnomnom -h

Usage of ldapnomnom:
  -charset string
        Characters to use in bruteforcing (default "abcdefghijklmnopqrstuvwxyz0123456789.@")
  -discover-format
        Stop after finding a sample of usernames for format review
  -discovery-hits int
        Number of unique usernames to find in format discovery mode (default 5)
  -dnsdomain string
        DNS domain for DC discovery; auto-detected if not supplied
  -dump
        Just dump the rootDSE, no bruteforcing
  -ignorecert
        Disable certificate checks (default true)
  -input string
        File to read usernames from, uses stdin if not supplied
  -maxlength int
        Maximum length of generated usernames (default 5)
  -maxrequests int
        Disconnect and reconnect a connection after n requests, 0 to disable
  -maxservers int
        Maximum amount of servers to run in parallel (default 8)
  -maxstrategy string
        How to select servers if more are found than wanted (fastest, random) (default "fastest")
  -minlength int
        Minimum length of generated usernames (default 1)
  -mode string
        Username source: static (file/stdin) or generate (length/charset) (default "static")
  -output string
        File to write detected usernames to, uses stdout if not supplied
  -parallel int
        How many connections per server to run in parallel (default 8)
  -port int
        LDAP port to connect to (389 or 636 typical) (default 389)
  -server string
        Comma-separated DC IPs or hostnames; auto-detected if not supplied
  -throttle int
        Global delay between requests in milliseconds; 0 disables throttling
  -tlsmode string
        Transport mode (TLS, StartTLS, NoTLS) (default "NoTLS")
  -verbose
        Show the latest unique username found
  -version
        Show version and exit
```

### Examples

Connect to up to 32 servers from contoso.local with 16 connections to each - FAAAAAAAST
```bash
ldapnomnom --input 10m_usernames.txt --output multiservers.txt --dnsdomain contoso.local --maxservers 32 --parallel 16
```

Connect to one named server with 4 connections
```bash
ldapnomnom --input 10m_usernames.txt --output results.txt --server 192.168.0.11 --parallel 4
```

Look for username lists to feed into this elsewhere - for instance the 10M list from [here](https://github.com/danielmiessler/SecLists/tree/master/Usernames)

Stop after finding five unique usernames in a mixed wordlist:
```bash
ldapnomnom --discover-format --input usernames.txt --server 192.168.0.11
```
Discovery checks candidates one at a time so it can stop at the requested number of hits.
The input order is preserved. A mixed wordlist alone cannot establish the format of the usernames found.
Review the results to assess whether they suggest a naming convention.

Dump readable rootDSE attributes from discovered servers to JSON:
```bash
ldapnomnom --output rootDSEs.json --dump
```

## Detection

- Nothing native in the Windows event logs are generated (tested on Windows 2016 / 2019)
- Microsoft Defender for Identity 2.228 (February 2024) adds [event ID 2437](https://learn.microsoft.com/en-us/defender-for-identity/reconnaissance-discovery-alerts#account-enumeration-reconnaissance-ldap-external-id-2437-preview) and is triggered if the number of failed requests (i.e. wrong guesses at usernames) crosses an unknown threshold
- Custom network level monitoring (unencrypted LDAP analysis or traffic volume for LDAPS) can also be used, though it's not reliable

## Mitigation

- None, this is part of the dcLocator stuff
- Rename your administrator account
- Audit accounts for having same password as the username
- Prevent kerberoasting by removing SPNs on as many accounts as possible
- Use long and complex passwords on accounts with SPNs

## History

During a discussion on Twitter about locating Kerberos services, someone hinted the existance of LDAP Ping requests. They're documented on [Microsofts Open Specifications Pages](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/895a7744-aff3-4f64-bcfa-f8c05915d2e9), and it contains pseudo code for how you initiate a LDAP Ping, what parameters it takes and the data returned. It immediately seemed obvious that there is an information leak here that can be abused.

After having released the tool, I can see I'm not the only one to spot this "mistake" which is clearly still around for historic backwards compatibility reasons.

If you want to avoid network level detection as an attacker you should use TLS on port 636 (tool defaults to unencrypted LDAP on port 389).

If you like Active Directory you might also like my attack graph tool [Adalanche](https://github.com/lkarlslund/Adalanche)
