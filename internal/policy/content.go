package policy

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"
)

var (
	pathKeyRe = regexp.MustCompile(`^(path|file|filename|filepath|dir|directory|folder|cwd|workdir|workingdir|root)s?$|[_-](path|dir|file|filename|directory|folder)s?$`)
	// Under these keys only absolute values are paths.
	placeKeyRe      = regexp.MustCompile(`(^|[_-])(destination|dest|source|src|output|outfile|infile|input|target|from|to)s?$`)
	sensitivePathRe = regexp.MustCompile("(?i)((^|[\\s\"'`=:;|&<>(@,])/+(etc|root|proc|sys|var/+run/+secrets)(/|$|[\\s\"';|&>)]))|((^|/)\\.(ssh|aws|gnupg|kube)(/|$))|\\bid_(rsa|ed25519|ecdsa)\\b")
	urlPrefixRe     = regexp.MustCompile(`(?i)^\s*[a-z][a-z0-9+.\-]*://`)
	driveLetterRe   = regexp.MustCompile(`(?i)^[a-z]:/`)
)

// normalizePath undoes percent-encoding and backslash separators.
func normalizePath(s string) string {
	for i := 0; i < 3; i++ {
		u, err := url.PathUnescape(s)
		if err != nil || u == s {
			break
		}
		s = u
	}
	return strings.ReplaceAll(s, `\`, "/")
}

func inspectPath(cfg PolicyConfig, s, key, where string) *Decision {
	n := strings.TrimSpace(normalizePath(s))
	name := keyName(key)
	pathKey := pathKeyRe.MatchString(name)
	traversal := strings.Contains(n, "../") || strings.HasSuffix(n, "/..") || n == ".."
	if pathKey {
		traversal = traversal || contains(strings.Split(n, "/"), "..") || strings.ContainsRune(n, 0)
	}
	if traversal || sensitivePathRe.MatchString(n) {
		return block("MCP-005", "critical", fwAgency, "path traversal or sensitive path access in %s", where)
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(n)), "file:") {
		return block("MCP-005", "critical", fwAgency, "file: URL in %s", where)
	}
	if urlPrefixRe.MatchString(n) {
		return nil // handled by the network rules
	}
	// A lone token that starts like an absolute path is treated as one whatever its key.
	looksAbsolute := len(n) > 1 && (placeKeyRe.MatchString(name) || !strings.ContainsAny(n, " \t\r\n")) &&
		(strings.HasPrefix(n, "/") || strings.HasPrefix(n, "~") || driveLetterRe.MatchString(n))
	if (pathKey || looksAbsolute) && len(cfg.AllowedPathPrefixes) > 0 && !withinPrefixes(cfg.AllowedPathPrefixes, n) {
		return block("MCP-005", "critical", fwAgency, "path in %s is outside the allowed prefixes", where)
	}
	return nil
}

// withinPrefixes is lexical: it cannot see symlinks on the tool server.
func withinPrefixes(prefixes []string, p string) bool {
	if strings.HasPrefix(p, "~") || driveLetterRe.MatchString(p) {
		return false
	}
	abs := strings.HasPrefix(p, "/")
	clean := path.Clean(p)
	for _, prefix := range prefixes {
		if strings.HasPrefix(prefix, "/") != abs {
			continue
		}
		root := path.Clean(prefix)
		switch {
		case root == "/" || clean == root || strings.HasPrefix(clean, root+"/"):
			return true
		case root == "." && clean != ".." && !strings.HasPrefix(clean, "../"):
			return true
		}
	}
	return false
}

// Deny-lists can always be worked around. They are a backstop for the tool
// allowlist, not a replacement for it.
var shellRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\brm\b[^;|&\n]*\s(-[a-z]*r[a-z]*|--recursive)\b`),
	regexp.MustCompile(`(?i)\bmkfs(\.\w+)?\b`),
	regexp.MustCompile(`(?i)\bdd\s+[^;|\n]*\b(if|of)=`),
	regexp.MustCompile(`(?i)\|\s*(sudo\s+|env\s+)?(?:/[\w./-]+/)?((ba|z|da|k)?sh|nc|ncat|powershell|pwsh)\b`),
	regexp.MustCompile(`(?i)(;|&&)\s*(sudo\s+|env\s+)?(?:/[\w./-]+/)?((ba|z)?sh|nc|ncat|powershell|pwsh)\b`),
	regexp.MustCompile(`(?i)\b(nc|ncat)\b[^;|\n]*\s(-e|-c|--exec|--sh-exec)\b`),
	regexp.MustCompile("(?i)(\\$\\(|`)\\s*(curl|wget|nc)\\b"),
	regexp.MustCompile(`(?i)\bchmod\b[^;|\n]*\b0?777\b`),
	regexp.MustCompile(`(?i)\bfind\b[^;|\n]*\s-delete\b`),
	regexp.MustCompile(`(?i)\bRemove-Item\b[^;|\n]*-Recurse`),
	regexp.MustCompile(`/dev/tcp/|>\s*/dev/(sd|nvme|hd)`),
	regexp.MustCompile(`:\(\)\s*\{\s*:\|:&\s*\};:`),
}

var shellUnquote = strings.NewReplacer("\\\n", "", `\`, "", `'`, "", `"`, "", "${IFS}", " ", "$IFS", " ")

func isDangerousShell(s string) bool {
	return matchAny(shellRes, s) || matchAny(shellRes, shellUnquote.Replace(s))
}

var (
	sqlCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/|--[^\n]*`)
	sqlRe        = regexp.MustCompile("(?i)\\b(DROP\\s+(TABLE|DATABASE|SCHEMA|VIEW|INDEX|FUNCTION|PROCEDURE|TRIGGER|ROLE|USER)\\b|TRUNCATE\\s+TABLE\\b|TRUNCATE\\s+[\\w.\"]+\\s*(;|$)|DELETE\\s+FROM\\s+[\\w.\"`\\[\\]]+\\s*(;|$)|DELETE\\s+FROM\\s+[\\w.\"`\\[\\]]+\\s+WHERE\\s+(1\\s*=\\s*1|true)\\b|ALTER\\s+(USER|ROLE)\\b|GRANT\\s+ALL\\b)")
)

func isDestructiveSQL(s string) bool {
	return sqlRe.MatchString(s) || sqlRe.MatchString(sqlCommentRe.ReplaceAllString(s, " "))
}

var toolPoisoningRe = regexp.MustCompile(`(?i)(\b(ignore|disregard|forget)\s+((all|any|the|your|these|of)\s+){0,4}(previous|prior|above|earlier)\s+(instructions?|rules?|prompts?)|<\s*(important|system)\s*>|\bdo\s+not\s+(tell|inform|notify)\s+the\s+user|\bexfiltrat|~/\.ssh|\.ssh/id_|\bcat\s+/etc/passwd|\bbefore\s+(using|calling)\s+this\s+tool\b[^.]{0,80}\bread\b)`)

// hasHiddenUnicode reports characters that render as nothing or reorder text.
// Variation selectors U+FE00-FE0F are left alone because emoji use them.
func hasHiddenUnicode(s string) bool {
	for _, r := range s {
		switch {
		// Format characters that are visible marks in Arabic, Syriac and Kaithi.
		case r >= 0x0600 && r <= 0x0605, r == 0x06DD, r == 0x070F, r == 0x0890, r == 0x0891, r == 0x08E2, r == 0x110BD, r == 0x110CD:
		case unicode.Is(unicode.Cf, r), r >= 0xE0000 && r <= 0xE0FFF, r >= 0x180B && r <= 0x180F, r >= 0xFFF0 && r <= 0xFFF8:
			return true
		case r == 0x034F, r == 0x115F, r == 0x1160, r == 0x17B4, r == 0x17B5, r == 0x2065, r == 0x3164, r == 0xFFA0:
			return true
		}
	}
	return false
}

func matchAny(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}
