package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Showmax/go-fqdn"
	"github.com/lkarlslund/ldap/v3"
	"golang.org/x/term"
)

//go:generate go run github.com/dmarkham/enumer -output enums_generated.go -type TLSmode enums.go

type TLSmode byte

const (
	TLS      TLSmode = 0
	StartTLS TLSmode = 1
	NoTLS    TLSmode = 2
)

type NetLogonExResponse struct {
	OpCode     uint16
	Sbz        uint16
	Flags      uint32
	DomainGUID [16]byte
}

const banner = ` __    ____  _____ _____                             
|  |  |    \|  _  |  _  |___ ___ _____ ___ ___ _____ 
|  |__|  |  |     |   __|   | . |     |   | . |     |
|_____|____/|__|__|__|  |_|_|___|_|_|_|_|_|___|_|_|_|`

var Version = "1.5.2"

func main() {
	version := flag.Bool("version", false, "Show version and exit")
	verbose := flag.Bool("verbose", false, "Show the latest unique username found")
	server := flag.String("server", "", "Comma-separated DC IPs or hostnames; auto-detected if not supplied")
	dnsdomain := flag.String("dnsdomain", "", "DNS domain for DC discovery; auto-detected if not supplied")
	port := flag.Int("port", 389, "LDAP port to connect to (389 or 636 typical)")
	tlsmodeString := flag.String("tlsmode", "NoTLS", "Transport mode (TLS, StartTLS, NoTLS)")
	ignoreCert := flag.Bool("ignorecert", true, "Disable certificate checks")

	inputname := flag.String("input", "", "File to read usernames from, uses stdin if not supplied")
	outputname := flag.String("output", "", "File to write detected usernames to, uses stdout if not supplied")
	discoverFormat := flag.Bool("discover-format", false, "Stop after finding a sample of usernames for format review")
	discoveryHits := flag.Int("discovery-hits", 5, "Number of unique usernames to find in format discovery mode")

	dumpDSE := flag.Bool("dump", false, "Just dump the rootDSE, no bruteforcing")

	// bruteforce usernames
	mode := flag.String("mode", "static", "Username source: static (file/stdin) or generate (length/charset)")
	minlen := flag.Int("minlength", 1, "Minimum length of generated usernames")
	maxlen := flag.Int("maxlength", 5, "Maximum length of generated usernames")
	charset := flag.String("charset", "abcdefghijklmnopqrstuvwxyz0123456789.@", "Characters to use in bruteforcing")

	// evasive maneuvers
	throttle := flag.Int("throttle", 0, "Global delay between requests in milliseconds; 0 disables throttling")
	maxrequests := flag.Int("maxrequests", 0, "Disconnect and reconnect a connection after n requests, 0 to disable")

	maxservers := flag.Int("maxservers", 8, "Maximum amount of servers to run in parallel")
	maxstrategy := flag.String("maxstrategy", "fastest", "How to select servers if more are found than wanted (fastest, random)")
	parallel := flag.Int("parallel", 8, "How many connections per server to run in parallel")

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "LDAP Nom Nom %s\n\nUsage of %s:\n", Version, os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if *version || flag.Arg(0) == "version" {
		fmt.Printf("LDAP Nom Nom %s\n", Version)
		return
	}
	if *parallel < 1 || *maxservers < 1 {
		log.Fatal("parallel and maxservers must be greater than zero")
	}
	if *discoverFormat && (*mode != "static" || *discoveryHits < 1) {
		log.Fatal("format discovery requires static mode and discovery-hits greater than zero")
	}

	fmt.Println(banner)
	fmt.Printf("Version: %s\n", Version)
	fmt.Println()
	fmt.Println("IN  SPACE  NO  ONE  CAN  HEAR  YOU  NOM  NOM  USERNAMES")
	fmt.Println()

	tlsmode, err := TLSmodeString(*tlsmodeString)
	if err != nil {
		log.Fatalf("unknown TLS mode %v", tlsmode)
	}

	output := os.Stdout
	if *outputname != "" {
		output, err = os.Create(*outputname)
		if err != nil {
			log.Fatalf("Could not create %v: %v", *outputname, err)
		}
	}
	defer output.Close()

	var pbmax int
	input := os.Stdin
	if *mode == "static" && *inputname != "" {
		input, err = os.Open(*inputname)
		if err != nil {
			log.Fatalf("Can't open %v: %v", *inputname, err)
		}
		defer input.Close()

		if *outputname != "" {
			// Count lines
			buf := make([]byte, 128*1024)
			lineSep := []byte{'\n'}
			br := bufio.NewReaderSize(input, 16*1024*1024)
			var last byte
			var size int
			for {
				c, err := br.Read(buf)
				pbmax += bytes.Count(buf[:c], lineSep)
				if c > 0 {
					last = buf[c-1]
					size += c
				}

				if err == io.EOF {
					break
				}
				if err != nil {
					log.Fatalf("failed to read from input file: %s", err)
				}
			}
			if size > 0 && last != '\n' {
				pbmax++
			}
			if _, err := input.Seek(0, io.SeekStart); err != nil {
				log.Fatalf("failed to rewind input file: %v", err)
			}
			log.Printf("Input lines: %d", pbmax)
		}
	} else if *mode == "generate" {
		for curlength := *minlen; curlength <= *maxlen; curlength++ {
			sg := NewStringGen(*charset, curlength)
			pbmax += int(sg.Complexity())
		}
		fmt.Printf("Generating %v usernames ranging in length from %v to %v\n", pbmax, *minlen, *maxlen)
	}

	names := bufio.NewScanner(input)
	names.Split(bufio.ScanLines)

	var servers []string
	if *server != "" {
		servers = strings.Split(*server, ",")
	}

	// AUTODETECTION
	if len(servers) == 0 {
		domainDetected := *dnsdomain == ""
		var detectedCount int
		var dservers []*net.SRV
		// We only need to auto-detect the domain if the server is not supplied
		if *dnsdomain == "" {
			var candidates []string
			seen := make(map[string]bool)
			addCandidate := func(domain string) {
				domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
				if domain != "" && !seen[domain] {
					seen[domain] = true
					candidates = append(candidates, domain)
				}
			}
			addCandidate(os.Getenv("USERDNSDOMAIN"))
			if f, err := os.Open("/etc/resolv.conf"); err == nil {
				scanner := bufio.NewScanner(f)
				for scanner.Scan() {
					fields := strings.Fields(scanner.Text())
					if len(fields) > 1 && (fields[0] == "search" || fields[0] == "domain") {
						for _, domain := range fields[1:] {
							if strings.HasPrefix(domain, "#") || strings.HasPrefix(domain, ";") {
								break
							}
							addCandidate(domain)
						}
					}
				}
				if err := scanner.Err(); err != nil {
					log.Printf("Could not read DNS search domains: %v", err)
				}
				f.Close()
			}
			if f, err := fqdn.FqdnHostname(); err == nil && strings.Contains(f, ".") {
				addCandidate(f[strings.Index(f, ".")+1:])
			}
			var validated []string
			for _, candidate := range candidates {
				_, records, err := net.LookupSRV("", "", "_ldap._tcp.dc._msdcs."+candidate)
				if err == nil && len(records) > 0 {
					validated = append(validated, candidate)
					dservers = records
				}
			}
			if len(validated) > 1 {
				log.Fatalf("Multiple AD domains detected: %s; specify --dnsdomain", strings.Join(validated, ", "))
			}
			if len(validated) == 1 {
				*dnsdomain = validated[0]
				fmt.Fprintf(os.Stderr, "Use detected AD domain %q? [y/N]: ", *dnsdomain)
				var answer string
				// Avoid consuming piped usernames when asking for confirmation.
				tty := os.Stdin
				if !term.IsTerminal(int(tty.Fd())) {
					var err error
					tty, err = os.Open("/dev/tty")
					if err != nil {
						log.Fatal("Cannot confirm detected domain; specify --dnsdomain or --server")
					}
				}
				_, err = fmt.Fscanln(tty, &answer)
				if tty != os.Stdin {
					tty.Close()
				}
				if err != nil || (!strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes")) {
					log.Fatal("Domain discovery cancelled; specify --dnsdomain or --server")
				}
			}
		}
		if *dnsdomain == "" {
			log.Fatal("Domain auto-detection failed; specify --dnsdomain or --server")
		} else {
			// Auto-detect server
			if !domainDetected {
				_, dservers, err = net.LookupSRV("", "", "_ldap._tcp.dc._msdcs."+*dnsdomain)
			}
			if len(dservers) != 0 {
				detectedServers := make([]string, len(dservers))
				detectedCount = len(dservers)
				for i, ds := range dservers {
					detectedServers[i] = strings.TrimRight(ds.Target, ".")
				}

				if len(detectedServers) == 1 {
					servers = []string{detectedServers[0]}
				} else if len(detectedServers) <= *maxservers {
					// Just add all of them
					servers = detectedServers
				} else {
					switch strings.ToLower(*maxstrategy) {
					case "fastest":
						// Find the best performing servers
						var benchWG sync.WaitGroup
						var benchLock sync.Mutex
						type benchResult struct {
							server     string
							iterations int
						}
						var benchResults []benchResult

						benchWG.Add(len(detectedServers))
						for _, serverToBench := range detectedServers {
							go func(server string) {
								starttime := time.Now()
								var conn *ldap.Conn
								var err error
								switch tlsmode {
								case NoTLS:
									conn, err = ldap.Dial("tcp", fmt.Sprintf("%s:%d", server, *port))
								case StartTLS:
									conn, err = ldap.Dial("tcp", fmt.Sprintf("%s:%d", server, *port))
									if err == nil {
										err = conn.StartTLS(&tls.Config{ServerName: server})
									}
								case TLS:
									config := &tls.Config{
										ServerName:         server,
										InsecureSkipVerify: *ignoreCert,
									}
									conn, err = ldap.DialTLS("tcp", fmt.Sprintf("%s:%d", server, *port), config)
								}

								if err != nil {
									log.Printf("Problem connecting to %v: %v", server, err)
									benchWG.Done()
									return
								}
								defer conn.Close()

								var iterations int
								for time.Since(starttime) < time.Second*2 {
									// NetLogon lookup without username
									request := ldap.NewSearchRequest("",
										ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
										"(&(NtVer=\x06\x00\x00\x00)(AAC=\x10\x00\x00\x00))", // The filter to apply
										[]string{"NetLogon"}, // A list attributes to retrieve
										nil,
									)
									_, err := conn.Search(request)
									if err != nil {
										log.Printf("failed to execute search request: %v", err)
										benchWG.Done()
										return
									}
									iterations++
								}
								benchLock.Lock()
								benchResults = append(benchResults, benchResult{
									server:     server,
									iterations: iterations,
								})
								benchLock.Unlock()
								benchWG.Done()
							}(serverToBench)
						}
						benchWG.Wait()

						sort.Slice(benchResults, func(i, j int) bool {
							return benchResults[i].iterations > benchResults[j].iterations
						})
						for i := 0; i < *maxservers && i < len(benchResults); i++ {
							servers = append(servers, benchResults[i].server)
						}
					case "random":
						rand.Shuffle(len(detectedServers), func(i, j int) {
							detectedServers[i], detectedServers[j] = detectedServers[j], detectedServers[i]
						})
						servers = append(servers, detectedServers[:*maxservers]...)
					default:
						log.Fatalf("Unknown strategy %v", *maxstrategy)
					}
				}
			}
			if len(servers) > 0 {
				domainSource := "Domain"
				if domainDetected {
					domainSource = "Auto-detected domain"
				}
				if detectedCount == len(servers) {
					log.Printf("%s %s: using %d domain controllers", domainSource, *dnsdomain, len(servers))
				} else {
					log.Printf("%s %s: detected %d domain controllers, using %d", domainSource, *dnsdomain, detectedCount, len(servers))
				}
			} else {
				log.Fatal("AD controller auto-detection failed, use '--server' parameter")
			}
		}
	}
	// END OF AUTODETECTION

	if len(servers) == 0 {
		log.Fatal("missing AD controller server name - please provide this on commandline")
	}
	if *verbose {
		for _, server := range servers {
			addresses, err := net.LookupHost(server)
			if err != nil {
				log.Printf("Could not resolve controller %s: %v", server, err)
				continue
			}
			log.Printf("Controller %s: %s", server, strings.Join(addresses, ", "))
		}
	}

	if *dumpDSE {
		type response struct {
			Server   string
			Error    string              `json:",omitempty"`
			Response map[string][]string `json:",omitempty"`
		}

		var responses []response

		for _, server := range servers {
			var conn *ldap.Conn
			switch tlsmode {
			case NoTLS:
				conn, err = ldap.Dial("tcp", fmt.Sprintf("%s:%d", server, *port))
			case StartTLS:
				conn, err = ldap.Dial("tcp", fmt.Sprintf("%s:%d", server, *port))
				if err == nil {
					err = conn.StartTLS(&tls.Config{ServerName: server})
				}
			case TLS:
				config := &tls.Config{
					ServerName:         server,
					InsecureSkipVerify: *ignoreCert,
				}
				conn, err = ldap.DialTLS("tcp", fmt.Sprintf("%s:%d", server, *port), config)
			}

			if err != nil {
				log.Printf("Problem connecting to LDAP %v server: %v", server, err)
				continue
			}

			result, err := dumpRootDSE(conn)

			nr := response{
				Server:   server,
				Response: result,
			}
			if err != nil {
				nr.Error = err.Error()
			}
			responses = append(responses, nr)
			conn.Close()
		}

		// all done
		js, _ := json.Marshal(responses)

		// sort JSON, stupid hack but it works
		var ifce any
		json.Unmarshal(js, &ifce)
		js, _ = json.MarshalIndent(ifce, "", "  ")

		output.Write(js)
		return
	}

	inputqueue := make(chan string, 128)
	retryqueue := make(chan string, *parallel*len(servers))
	outputqueue := make(chan string, 128)
	// Discovery submits one candidate at a time. Acknowledge output before
	// signaling completion so the producer sees the updated unique-hit count.
	discoveryAck := make(chan struct{})
	discoveryCompleted := make(chan struct{}, 1)

	var jobs sync.WaitGroup
	var tasks sync.WaitGroup
	var checked, found, failed atomic.Int64
	type connectionFailure struct {
		count int
		err   error
	}
	var failureMutex sync.Mutex
	connectionFailures := make(map[string]connectionFailure)
	var failureCount int
	var lastFailedServer string
	recordFailure := func(server string, err error) {
		failureMutex.Lock()
		failure := connectionFailures[server]
		failure.count++
		failure.err = err
		connectionFailures[server] = failure
		failureCount++
		lastFailedServer = server
		failureMutex.Unlock()
	}
	done := make(chan struct{})
	var remaining atomic.Int64
	remaining.Store(int64(*parallel * len(servers)))

	var throttleTimer *time.Ticker
	if *throttle > 0 {
		throttleTimer = time.NewTicker(time.Millisecond * time.Duration(*throttle))
		defer throttleTimer.Stop()
	}

	jobs.Add(*parallel * len(servers))
	for _, server := range servers {
		for range *parallel {
			go func(server string) {
				defer jobs.Done()
				defer func() {
					if remaining.Add(-1) == 0 {
						close(done)
					}
				}()
				var requests int
				var conn *ldap.Conn
				var username string
				var pending bool
				for {
					if conn == nil {
						// Try the original server first, then the other DCs.
						for n := range len(servers) {
							target := servers[n]
							if n == 0 {
								target = server
							} else if target == server {
								target = servers[0]
							}
							var err error
							switch tlsmode {
							case NoTLS:
								conn, err = ldap.Dial("tcp", fmt.Sprintf("%s:%d", target, *port))
							case StartTLS:
								conn, err = ldap.Dial("tcp", fmt.Sprintf("%s:%d", target, *port))
								if err == nil {
									err = conn.StartTLS(&tls.Config{ServerName: target})
								}
							case TLS:
								config := &tls.Config{
									ServerName:         target,
									InsecureSkipVerify: *ignoreCert,
								}
								conn, err = ldap.DialTLS("tcp", fmt.Sprintf("%s:%d", target, *port), config)
							}
							if err == nil {
								server = target
								break
							}
							if conn != nil {
								conn.Close()
								conn = nil
							}
							recordFailure(target, err)
						}
						if conn == nil {
							if pending {
								retryqueue <- username
							}
							return
						}
						requests = 0
					}

					if !pending {
						var ok bool
						select {
						case username = <-retryqueue:
						case username, ok = <-inputqueue:
							if !ok {
								select {
								case username = <-retryqueue:
								default:
									conn.Close()
									return
								}
							}
						}
						pending = true
					}
					// do throttling if needed
					if throttleTimer != nil {
						<-throttleTimer.C
					}

					request := ldap.NewSearchRequest(
						"", // The base dn to search
						ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
						"(&(NtVer=\x06\x00\x00\x00)(AAC=\x10\x00\x00\x00)(User="+username+"))", // The filter to apply
						[]string{"NetLogon"}, // A list attributes to retrieve
						nil,
					)
					response, err := conn.Search(request)
					if err != nil {
						if v, ok := err.(*ldap.Error); ok {
							if v.ResultCode == 200 {
								// network error
								recordFailure(server, err)
								conn.Close()
								conn = nil
								continue
							}
						}
						log.Printf("failed to execute search request: %v\n", err)
						failed.Add(1)
						tasks.Done()
						pending = false
						if *discoverFormat {
							discoveryCompleted <- struct{}{}
						}
						continue
					}

					// Did we catch something?
					if len(response.Entries) > 0 && len(response.Entries[0].Attributes) > 0 && len(response.Entries[0].Attributes[0].ByteValues) > 0 {
						res := response.Entries[0].Attributes[0].ByteValues[0]
						if len(res) > 2 && res[0] == 0x17 && res[1] == 00 {
							outputqueue <- username
							if *discoverFormat {
								<-discoveryAck
							}
						}
					}
					checked.Add(1)
					tasks.Done()
					pending = false
					if *discoverFormat {
						discoveryCompleted <- struct{}{}
					}

					// Should we start a new connection to avoid detection
					requests++
					if *maxrequests != 0 && requests == *maxrequests {
						requests = 0
						conn.Close()
						conn = nil
					}
				}
			}(server)
		}
	}

	var outputWG sync.WaitGroup
	dedupnames := make(map[string]struct{})
	color := term.IsTerminal(int(os.Stderr.Fd()))
	var lastMatchMutex sync.Mutex
	var lastMatch string
	outputWG.Add(1)

	go func() {
		for username := range outputqueue {
			lcasename := strings.ToLower(username)
			if _, exists := dedupnames[lcasename]; !exists {
				fmt.Fprintln(output, username)
				dedupnames[lcasename] = struct{}{}
				found.Add(1)
				if *verbose {
					lastMatchMutex.Lock()
					lastMatch = username
					lastMatchMutex.Unlock()
					if !color {
						fmt.Fprintf(os.Stderr, "Found: %q\n", username)
					}
				}
			}
			if *discoverFormat {
				discoveryAck <- struct{}{}
			}
		}
		outputWG.Done()
	}()

	start := time.Now()
	progressDone := make(chan struct{})
	progressStopped := make(chan struct{})
	go func() {
		defer close(progressStopped)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if color {
					rate := float64(checked.Load()) / time.Since(start).Seconds()
					match := ""
					if *verbose {
						lastMatchMutex.Lock()
						if lastMatch != "" {
							match = fmt.Sprintf(" | Last: %q", lastMatch)
						}
						lastMatchMutex.Unlock()
					}
					failureMutex.Lock()
					warning := ""
					if failureCount > 0 {
						warning = fmt.Sprintf(" | Connection errors: %d (last: %s)", failureCount, lastFailedServer)
					}
					failureMutex.Unlock()
					fmt.Fprintf(os.Stderr, "\r\033[2K\033[36mUsernames checked: %d | Found: %d%s | %.0f/s | %s%s\033[0m", checked.Load(), found.Load(), match, rate, time.Since(start).Round(time.Second), warning)
				}
			case <-progressDone:
				return
			}
		}
	}()

	var submitted int64
	var interrupted bool
	enqueue := func(username string) bool {
		tasks.Add(1)
		select {
		case inputqueue <- username:
			submitted++
			return true
		case <-done:
			tasks.Done()
			interrupted = true
			return false
		}
	}
	switch *mode {
	case "static":
	staticLoop:
		for names.Scan() {
			username := names.Text()
			if username != "" {
				if strings.ContainsAny(username, `"/\:;|=,+*?<>`) {
					continue
				}
				if !enqueue(username) {
					break
				}
				if *discoverFormat {
					select {
					case <-discoveryCompleted:
					case <-done:
						interrupted = true
						break staticLoop
					}
					if found.Load() >= int64(*discoveryHits) {
						break
					}
				}
			}
		}
		if err := names.Err(); err != nil {
			log.Printf("Error reading input: %v", err)
			failed.Add(1)
		}
	case "generate":
	generateLoop:
		for curlength := *minlen; curlength <= *maxlen; curlength++ {
			sg := NewStringGen(*charset, curlength)
			for sg.Next() {
				if !enqueue(sg.String()) {
					break generateLoop
				}
			}
		}
	}
	tasksFinished := make(chan struct{})
	go func() {
		tasks.Wait()
		close(tasksFinished)
	}()
	select {
	case <-tasksFinished:
		close(inputqueue)
	case <-done:
		close(inputqueue)
		close(retryqueue)
		for range inputqueue {
			tasks.Done()
		}
		for range retryqueue {
			tasks.Done()
		}
		<-tasksFinished
	}

	jobs.Wait()
	close(outputqueue)
	outputWG.Wait()
	close(progressDone)
	<-progressStopped
	fmt.Fprintln(os.Stderr)
	if *discoverFormat {
		fmt.Fprintf(os.Stderr, "Discovery: %d unique usernames found (target: %d)\n", found.Load(), *discoveryHits)
		fmt.Fprintln(os.Stderr, "Username format cannot be determined from a mixed wordlist alone.")
	}
	if interrupted || checked.Load() != submitted || failed.Load() != 0 {
		failedServers := make([]string, 0, len(connectionFailures))
		for server := range connectionFailures {
			failedServers = append(failedServers, server)
		}
		sort.Strings(failedServers)
		for _, server := range failedServers {
			failure := connectionFailures[server]
			fmt.Fprintf(os.Stderr, "Warning: %s had %d connection errors; last error: %v\n", server, failure.count, failure.err)
		}
		if color {
			fmt.Fprint(os.Stderr, "\033[33m")
		}
		fmt.Fprintf(os.Stderr, "Scan incomplete: %d checked | Found: %d\n", checked.Load(), found.Load())
	} else {
		if color {
			fmt.Fprint(os.Stderr, "\033[32m")
		}
		fmt.Fprintf(os.Stderr, "Scan complete: %d checked | Found: %d\n", checked.Load(), found.Load())
	}
	if color {
		fmt.Fprint(os.Stderr, "\033[0m")
	}
}
