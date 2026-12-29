package intercept

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// A host name written without a scheme or a port (curl evil.com) is a target
// when it stands where a network program reads a host. The position decides,
// never the look of the word: x.py is a script for python3 and a host for curl.
// This reading only adds targets to the ones the command-string rules find.
//
// Documented limits: names, and ssh -o settings, in variables, files (-iL, -l), standard input or
// scripts, names without a dot (other than localhost) and programs that are not
// listed here (dig, whois) are not read. The sandbox proxy is the barrier.

const (
	kindCurl    = iota // curl, wget: every free argument
	kindHTTPie         // http, https, xh: the first argument that is not a method
	kindAll            // nmap, ping: every free argument
	kindConnect        // nc, telnet: host, then port
	kindRemote         // ssh, sftp, ftp: the destination
	kindCopy           // scp, rsync: host:path
	kindOption         // scanners: the value of the target option only
)

type nameProgram struct {
	kind int
	// port is the one the program connects to when the word writes none; 0 = it
	// has no single one.
	port int
	// web marks a program that speaks HTTP: only its names reach the guard of
	// requests that change data.
	web bool
	// cluster allows short options to be written together (-sSL, -ofile).
	cluster bool
	// portFlag is the option that sets the port of a remote program or scanner.
	portFlag string
	flags    map[string]bool // options without a value
	values   map[string]bool // options that take one
	// hosts are options whose value names a host, with the port it defaults to.
	hosts map[string]int
}

// optionSet spells the options of a list: one letter as -x, longer as --name.
// A word that starts with a dash is kept as it is (nmap's -oN).
func optionSet(names string) map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Fields(names) {
		switch {
		case strings.HasPrefix(n, "-"):
		case len(n) == 1:
			n = "-" + n
		default:
			n = "--" + n
		}
		out[n] = true
	}
	return out
}

// optionsOf spells the options of the curl or wget table.
func optionsOf(short []map[byte]bool, long ...map[string]bool) map[string]bool {
	out := map[string]bool{}
	for _, set := range short {
		for c := range set {
			out["-"+string(c)] = true
		}
	}
	for _, set := range long {
		for n := range set {
			out["--"+n] = true
		}
	}
	return out
}

var namePrograms = func() map[string]*nameProgram {
	curl := &nameProgram{kind: kindCurl, port: 80, web: true, cluster: true,
		flags:  optionsOf([]map[byte]bool{curlOptions.shortFlags}, curlOptions.longFlags),
		values: optionsOf([]map[byte]bool{curlOptions.shortArgs, curlOptions.shortData}, curlOptions.longArgs, curlOptions.longData),
		hosts: map[string]int{"--url": 80, "-x": 1080, "--proxy": 1080, "--preproxy": 1080,
			"--socks4": 1080, "--socks4a": 1080, "--socks5": 1080, "--socks5-hostname": 1080}}
	wget := &nameProgram{kind: kindCurl, port: 80, web: true, cluster: true,
		flags:  optionsOf([]map[byte]bool{wgetOptions.shortFlags}, wgetOptions.longFlags),
		values: optionsOf([]map[byte]bool{wgetOptions.shortArgs}, wgetOptions.longArgs, wgetOptions.longData)}
	httpie := func(port int) *nameProgram {
		return &nameProgram{kind: kindHTTPie, port: port, web: true, cluster: true,
			flags: optionsOf(nil, nameSet("json form multipart body headers verbose offline follow ignore-stdin check-status "+
				"download continue stream quiet all help version")),
			values: optionSet("a auth A auth-type o output s style p print P pretty session session-read-only timeout " +
				"proxy verify cert cert-key max-redirects boundary raw default-scheme")}
	}
	nmap := &nameProgram{kind: kindAll,
		flags: optionSet("-sS -sT -sU -sV -sC -sn -sP -sA -sW -sM -sN -sF -sX -sY -sZ -sO -sL -Pn -PS -PA -PU -PY -PE -PP -PM -PO -PR " +
			"-T0 -T1 -T2 -T3 -T4 -T5 -v -vv -vvv -d -dd -n -R -F -r -O -A -6 -f -V -h -p- " +
			"open reason traceroute packet-trace iflist privileged unprivileged send-eth send-ip badsum osscan-limit " +
			"osscan-guess version-light version-all version-trace script-trace script-updatedb no-stylesheet webxml " +
			"append-output noninteractive system-dns defeat-rst-ratelimit"),
		values: optionSet("p -oN -oX -oG -oS -oA -oM -iL -iR script script-args script-args-file script-help exclude excludefile " +
			"exclude-ports dns-servers e S D g -sI -b source-port data data-string data-length ttl mtu spoof-mac proxies " +
			"max-retries host-timeout script-timeout min-rate max-rate top-ports port-ratio scan-delay max-scan-delay " +
			"min-parallelism max-parallelism min-hostgroup max-hostgroup min-rtt-timeout max-rtt-timeout " +
			"initial-rtt-timeout version-intensity datadir stats-every resume stylesheet ip-options scanflags")}
	ping := &nameProgram{kind: kindAll, cluster: true,
		flags:  optionSet("4 6 a A b d D f L n O q r R U v V h"),
		values: optionSet("c i W w s t I m M p Q S F l T")}
	traceroute := &nameProgram{kind: kindAll, cluster: true,
		flags:  optionSet("4 6 d F I T U n r A V e"),
		values: optionSet("f i m N p q s t w z g M P l")}
	nc := func(port int) *nameProgram {
		return &nameProgram{kind: kindConnect, port: port, cluster: true,
			flags: optionSet("4 6 d D h k l n r S t u U v z C N F b E 8 K L " +
				"listen ssl udp verbose keep-open nodns"),
			values: optionSet("p w s i x X I O T q e c g G M m P V o y Y " +
				"proxy proxy-type proxy-auth exec sh-exec lua-exec source source-port wait idle-timeout output")}
	}
	ssh := &nameProgram{kind: kindRemote, port: 22, cluster: true, portFlag: "-p",
		flags:  optionSet("4 6 A a C f G g K k M N n q s T t V v X x Y y"),
		values: optionSet("b c D E e F I i J L l m O o p Q R S W w B P"),
		hosts:  map[string]int{"-J": 22}}
	sftp := &nameProgram{kind: kindRemote, port: 22, cluster: true, portFlag: "-P",
		flags:  optionSet("4 6 A a C f N p q r v"),
		values: optionSet("b B c D F i J l o P R S s X"),
		hosts:  map[string]int{"-J": 22}}
	ftp := &nameProgram{kind: kindRemote, port: 21, cluster: true,
		flags:  optionSet("4 6 A d e f g i n p v V"),
		values: optionSet("P o")}
	scp := &nameProgram{kind: kindCopy, port: 22, cluster: true, portFlag: "-P",
		flags:  optionSet("3 4 6 A B C O p q r R s T v"),
		values: optionSet("c F i J l o P S D X"),
		hosts:  map[string]int{"-J": 22}}
	rsync := &nameProgram{kind: kindCopy, port: 22, cluster: true,
		values: optionSet("e rsh exclude include filter f exclude-from include-from files-from port password-file " +
			"log-file chmod chown B T temp-dir partial-dir backup-dir suffix compare-dest copy-dest link-dest " +
			"max-size min-size timeout contimeout bwlimit out-format rsync-path M address sockopts")}
	scanner := func(targets ...string) *nameProgram {
		p := &nameProgram{kind: kindOption, port: 80, web: true, hosts: map[string]int{}}
		for _, t := range targets {
			p.hosts[t] = 80
		}
		return p
	}
	nikto := scanner("-h", "-host", "--host", "-u", "--url")
	nikto.portFlag, nikto.values = "-p", map[string]bool{"-p": true, "-port": true}
	return map[string]*nameProgram{
		"curl": curl, "wget": wget,
		"http": httpie(80), "https": httpie(443), "xh": httpie(80),
		"nmap": nmap,
		"ping": ping, "ping6": ping, "traceroute": traceroute, "traceroute6": traceroute, "tracepath": traceroute,
		"nc": nc(0), "netcat": nc(0), "ncat": nc(0), "telnet": nc(23),
		"ssh": ssh, "sftp": sftp, "ftp": ftp,
		"scp": scp, "rsync": rsync,
		"sqlmap":      scanner("-u", "--url"),
		"ffuf":        scanner("-u"),
		"gobuster":    scanner("-u", "--url"),
		"feroxbuster": scanner("-u", "--url"),
		"nuclei":      scanner("-u", "-target", "--target"),
		"httpx":       scanner("-u", "-target", "--target"),
		"nikto":       nikto,
	}
}()

// fileExtensions are endings of file names. Several are also top-level domains,
// so they only decide about a word that may be the value of an unknown option.
var fileExtensions = strSet("py", "txt", "json", "html", "htm", "xml", "sh", "log", "md", "conf", "cfg", "ini",
	"zip", "gz", "tgz", "tar", "csv", "yaml", "yml", "js", "ts", "php", "rb", "rs", "go", "pdf", "png", "jpg",
	"out", "dat", "bin", "pem", "key", "crt", "lst", "app", "har", "pcap", "nse", "db")

var (
	// The last label reads as the one of reHostPort.
	reBareName = regexp.MustCompile(`\.[a-z][a-z0-9\-]*[a-z0-9]$`)
	reDigits   = regexp.MustCompile(`^\d{1,5}$`)
)

// scanNames adds the names a command line writes where a network program reads
// a host. A line the shell parser refuses adds nothing.
func (l *targetList) scanNames(command string) { l.walkNames(command, 0) }

func (l *targetList) walkNames(command string, depth int) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return
	}
	// Every command of the line: pipes, lists, loops, subshells, $(...).
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		prog, rest := unwrapNetworkCommand(words)
		if depth < argvMaxNestedPayloads {
			if payload, ok := extractShellDashCPayload(prog, rest); ok {
				l.walkNames(payload, depth+1)
				return true
			}
			if payload, ok := extractEvalPayload(prog, rest); ok {
				l.walkNames(payload, depth+1)
				return true
			}
		}
		if p := namePrograms[strings.TrimSuffix(prog, ".exe")]; p != nil {
			l.readNames(p, rest)
		}
		return true
	})
}

// unwrapNetworkCommand is unwrapSimpleCommand, and also strips the proxy
// wrappers.
func unwrapNetworkCommand(words []callWord) (string, []callWord) {
	for {
		prog, rest := unwrapSimpleCommand(words)
		switch prog {
		case "proxychains", "proxychains4", "torsocks":
			for len(rest) > 0 && rest[0].Literal && strings.HasPrefix(rest[0].Value, "-") {
				if rest[0].Value == "-f" {
					rest = wordsFrom(rest, 2)
					continue
				}
				rest = rest[1:]
			}
			words = rest
		default:
			return prog, rest
		}
	}
}

// nameArg is one free argument or option value of a command.
type nameArg struct {
	option  string // "" for a free argument
	value   string
	literal bool
	maybe   bool // may be the value of the unknown option before it
}

// parseNameArgs splits the words of a command into free arguments and option
// values. set holds every option that was written, with its last value.
func parseNameArgs(p *nameProgram, words []callWord) (args []nameArg, set map[string]string) {
	set = map[string]string{}
	pending, unknown, done := "", false, false
	option := func(name, value string, literal bool) {
		set[name] = value
		args = append(args, nameArg{option: name, value: value, literal: literal})
	}
	for _, w := range words {
		w = urlWord(w)
		v := w.Value
		switch {
		case pending != "":
			option(pending, v, w.Literal)
			pending = ""
		case !w.Literal || done || len(v) < 2 || v[0] != '-':
			args = append(args, nameArg{value: v, literal: w.Literal, maybe: unknown})
			unknown = false
		case v == "--":
			done = true
		default:
			unknown = false
			name, value, hasValue := strings.Cut(v, "=")
			_, isHost := p.hosts[name]
			switch {
			case p.values[name] || isHost:
				if hasValue {
					option(name, value, true)
				} else {
					pending = name
				}
			case p.flags[name]:
			case p.kind == kindOption:
				// -uVALUE; only the target option of a scanner is read.
				if _, ok := p.hosts[v[:2]]; ok || p.values[v[:2]] {
					option(v[:2], strings.TrimPrefix(v[2:], "="), true)
				}
			case v[1] != '-' && p.values[v[:2]] && !p.cluster:
				option(v[:2], v[2:], true)
			case v[1] != '-' && len(v) > 3 && p.values[v[:3]]:
				option(v[:3], v[3:], true) // nmap -oNfile
			case v[1] != '-' && p.cluster:
				for i := 1; i < len(v); i++ {
					short := "-" + v[i:i+1]
					if p.values[short] {
						if i+1 < len(v) {
							option(short, strings.TrimPrefix(v[i+1:], "="), true)
						} else {
							pending = short
						}
						break
					}
					if !p.flags[short] {
						unknown = i == len(v)-1 || !hasValue
						break
					}
					set[short] = ""
				}
				continue
			default:
				unknown = !hasValue
			}
			if p.flags[name] {
				set[name] = ""
			}
		}
	}
	return args, set
}

// urlWord takes as written an unquoted word whose only glob characters follow
// the host (evil.com/?id=1): the shell passes it on unless a file matches, and
// the host is the same either way.
func urlWord(w callWord) callWord {
	if w.Literal || w.word == nil || len(w.word.Parts) != 1 {
		return w
	}
	lit, ok := w.word.Parts[0].(*syntax.Lit)
	if !ok {
		return w
	}
	cut := strings.IndexAny(lit.Value, "/?#")
	if cut <= 0 || strings.ContainsAny(lit.Value[:cut], `*[]{}~\`) || strings.HasPrefix(lit.Value, "-") {
		return w
	}
	return callWord{Value: lit.Value, Literal: true, word: w.word}
}

// readNames adds the names of one command of a listed program.
func (l *targetList) readNames(p *nameProgram, words []callWord) {
	args, set := parseNameArgs(p, words)
	port := p.port
	switch {
	case p.kind == kindRemote || p.kind == kindCopy:
		// The first setting wins, as in ssh.
		found := false
		for _, a := range args {
			value := a.value
			if a.option == "-o" {
				var key string
				key, value = sshOption(value)
				if key != "port" {
					continue
				}
			} else if a.option == "" || a.option != p.portFlag {
				continue
			}
			if found {
				continue
			}
			if n := validPort(value); n != 0 {
				port, found = n, true
			} else if !a.literal {
				port, found = 0, true // in a variable: not known
			}
		}
		if n := validPort(set["--port"]); n != 0 {
			port = n
		}
	case p.kind == kindOption && p.portFlag != "":
		for _, flag := range []string{p.portFlag, p.portFlag + "ort"} {
			if v, ok := set[flag]; ok {
				port = validPort(v) // a list or a range has no single port: 0
			}
		}
	case p == namePrograms["nmap"]:
		port = validPort(set["-p"]) // one port asked for; a list or a range stays 0
	}
	if p.kind == kindConnect {
		if _, listening := set["-l"]; listening {
			return
		}
		if _, listening := set["--listen"]; listening {
			return
		}
	}
	var free []nameArg
	for _, a := range args {
		if a.option == "" {
			free = append(free, a)
		}
	}
	added := false
	add := func(word string, port int) bool {
		t, ok := nameTarget(word, port)
		if !ok {
			return false
		}
		l.addName(t, p.web)
		if p == namePrograms["curl"] || p == namePrograms["wget"] {
			// So that a block rule written on a URL meets it.
			l.urls = append(l.urls, "http://"+word)
		}
		added = true
		return true
	}
	for _, a := range args {
		if def, ok := p.hosts[a.option]; ok && a.option != "" && a.literal {
			values := []string{a.value}
			if a.option == "-J" || p.kind == kindOption {
				values = strings.Split(a.value, ",")
			}
			if p.kind == kindOption {
				def = port
			}
			for _, v := range values {
				add(v, def)
			}
		}
	}
	if p.kind == kindRemote || p.kind == kindCopy {
		// The real address of the destination, and the hosts in between.
		for _, a := range args {
			if a.option != "-o" || !a.literal {
				continue
			}
			switch key, value := sshOption(a.value); key {
			case "hostname":
				add(value, port)
			case "proxycommand":
				l.walkNames(value, argvMaxNestedPayloads)
			case "proxyjump":
				for _, v := range strings.Split(value, ",") {
					add(v, 22)
				}
			}
		}
	}
	var skipped []string
	readFree := func(a nameArg, word string, port int) {
		if !a.literal || word == "" {
			return
		}
		if a.maybe && fileExtensions[strings.ToLower(word[strings.LastIndexByte(word, '.')+1:])] {
			skipped = append(skipped, word)
			return
		}
		add(word, port)
	}
	switch p.kind {
	case kindCurl:
		for _, a := range free {
			readFree(a, a.value, port)
		}
	case kindHTTPie:
		for _, a := range free {
			if a.literal && isHTTPMethod(a.value) {
				continue
			}
			readFree(a, a.value, port)
			if !a.maybe {
				break
			}
		}
	case kindAll:
		for _, a := range free {
			for _, v := range strings.Split(a.value, ",") {
				readFree(a, v, port)
			}
		}
	case kindConnect:
		for i, a := range free {
			if a.maybe && i+1 < len(free) {
				readFree(a, a.value, port)
				continue
			}
			if i+1 < len(free) && free[i+1].literal && reDigits.MatchString(free[i+1].value) {
				port = validPort(free[i+1].value)
				if i+2 < len(free) {
					port = 0 // several ports
				}
			}
			readFree(a, a.value, port)
			break
		}
	case kindRemote:
		for i, a := range free {
			host := a.value[strings.LastIndexByte(a.value, '@')+1:]
			if j := strings.IndexByte(host, ':'); j >= 0 && !strings.Contains(a.value, "://") {
				host = host[:j] // sftp host:path
			}
			if p.port == 21 && i+1 < len(free) && reDigits.MatchString(free[i+1].value) {
				port = validPort(free[i+1].value)
			}
			readFree(a, host, port)
			if !a.maybe {
				break // what follows is the remote command
			}
		}
	case kindCopy:
		for _, a := range free {
			colon := strings.IndexByte(a.value, ':')
			slash := strings.IndexByte(a.value, '/')
			if !a.literal || colon <= 0 || slash >= 0 && slash < colon || strings.Contains(a.value, "://") {
				continue
			}
			host, n := a.value[:colon], port
			if strings.HasPrefix(a.value[colon:], "::") {
				n = 873 // rsync daemon
				if o := validPort(set["--port"]); o != 0 {
					n = o
				}
			}
			add(host[strings.LastIndexByte(host, '@')+1:], n)
		}
	}
	// Several file endings are top-level domains: a client of HTTP that names no
	// other host connects to the word that was set aside.
	if !added && (p.kind == kindCurl || p.kind == kindHTTPie) && !namesHost(args) {
		for _, word := range skipped {
			add(word, port)
		}
	}
}

// sshOption splits the value of ssh -o: "Key=value" or "Key value", the key in
// any case.
func sshOption(s string) (key, value string) {
	s = strings.TrimSpace(s)
	i := strings.IndexAny(s, "= \t")
	if i < 0 {
		return strings.ToLower(s), ""
	}
	return strings.ToLower(s[:i]), strings.Trim(s[i:], "= \t\"")
}

// namesHost reports whether a word already names a host the command-string
// rules read: a URL or an IP literal.
func namesHost(args []nameArg) bool {
	for _, a := range args {
		if strings.Contains(a.value, "://") {
			return true
		}
		if t, ok := NormalizeTarget(a.value); ok && a.option == "" && t.Kind != TargetDomain {
			return true
		}
	}
	return false
}

func isHTTPMethod(s string) bool {
	switch strings.ToUpper(s) {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT":
		return true
	}
	return false
}

// nameTarget reads a word as a client reads the authority of a URL: without
// user, path or query, and with its port, else port. ok is false unless it is a
// domain name with a dot and an alphabetic last label, or localhost.
func nameTarget(word string, port int) (Target, bool) {
	if strings.Contains(word, "://") {
		return Target{}, false // the command-string rules read a URL
	}
	t, ok := NormalizeTarget("tcp://" + word)
	if !ok || t.Kind != TargetDomain || !validHostname(t.Host) || t.Host != "localhost" && !reBareName.MatchString(t.Host) {
		return Target{}, false
	}
	if t.Port == 0 {
		t.Port = port
	}
	return t, true
}

// addName adds a target read by position. One that only programs other than
// HTTP clients name is marked, so that the guard of requests that change data
// leaves it out.
func (l *targetList) addName(t Target, web bool) {
	switch {
	case web:
		delete(l.nonHTTP, t)
	case !l.seen[t]:
		if l.nonHTTP == nil {
			l.nonHTTP = map[Target]bool{}
		}
		l.nonHTTP[t] = true
	}
	l.add(t)
}

// httpTargets are the targets of a call that an HTTP request can reach: those
// of ExtractTargets without the names of ping, ssh, nmap and the like.
func httpTargets(toolName string, input []byte) []Target {
	l := extractDeclared(toolName, input)
	var out []Target
	for _, t := range l.targets {
		if !l.nonHTTP[t] {
			out = append(out, t)
		}
	}
	return out
}
