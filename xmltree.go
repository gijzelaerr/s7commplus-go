package s7commplus

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// xmlNode is an element of a parsed XML document, kept the way Python's ElementTree
// keeps it: the character data before the first child is its text, the character data
// after an element's end tag its tail.
type xmlNode struct {
	tag      string
	attrs    []xmlAttr
	text     string
	hasText  bool
	children []*xmlNode
	tail     string
	hasTail  bool
}

type xmlAttr struct{ name, value string }

// The XML parser reads the documents controllers send as ElementTree.fromstring reads
// them, with namespaces expanded to {URI}local, and refuses what s7commplus-lean's
// Xml.lean refuses: names outside ASCII, processing instructions other than the
// declaration, a document type declaration with more than a name, and an encoding
// other than UTF-8. None of these has been seen in a controller document.

const (
	xmlNamespace   = "http://www.w3.org/XML/1998/namespace"
	xmlnsNamespace = "http://www.w3.org/2000/xmlns/"
)

var errXML = errors.New("XML document is not well-formed")

type xmlParser struct {
	s     []rune
	depth int
}

func xmlSpace(c rune) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func xmlNameStart(c rune) bool { return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || c == '_' }

func xmlNameChar(c rune) bool {
	return xmlNameStart(c) || ('0' <= c && c <= '9') || c == '-' || c == '.'
}

func isXMLChar(c rune) bool {
	return c == 9 || c == 10 || c == 13 || (0x20 <= c && c <= 0xD7FF) || (0xE000 <= c && c <= 0xFFFD) ||
		(0x10000 <= c && c <= 0x10FFFF)
}

func (p *xmlParser) at(lit string) bool {
	r := []rune(lit)
	if len(p.s) < len(r) {
		return false
	}
	for i, c := range r {
		if p.s[i] != c {
			return false
		}
	}
	return true
}

func (p *xmlParser) skipSpaces() {
	for len(p.s) > 0 && xmlSpace(p.s[0]) {
		p.s = p.s[1:]
	}
}

func (p *xmlParser) ncName() (string, bool) {
	if len(p.s) == 0 || !xmlNameStart(p.s[0]) {
		return "", false
	}
	n := 1
	for n < len(p.s) && xmlNameChar(p.s[n]) {
		n++
	}
	name := string(p.s[:n])
	p.s = p.s[n:]
	return name, true
}

// name reads an ASCII name with at most one colon between two parts.
func (p *xmlParser) name() (string, error) {
	prefix, ok := p.ncName()
	if !ok {
		return "", errXML
	}
	if len(p.s) > 0 && p.s[0] == ':' {
		p.s = p.s[1:]
		local, ok := p.ncName()
		if !ok || (len(p.s) > 0 && p.s[0] == ':') {
			return "", errXML
		}
		return prefix + ":" + local, nil
	}
	return prefix, nil
}

func xmlDigits(base int, ds []rune) (int, bool) {
	if len(ds) == 0 {
		return 0, false
	}
	v := 0
	for _, d := range ds {
		var x int
		switch {
		case '0' <= d && d <= '9':
			x = int(d - '0')
		case base == 16 && 'a' <= d && d <= 'f':
			x = int(d-'a') + 10
		case base == 16 && 'A' <= d && d <= 'F':
			x = int(d-'A') + 10
		default:
			return 0, false
		}
		v = v*base + x
		if v > 0x10FFFF {
			v = 0x110000
		}
	}
	return v, true
}

func xmlReference(body []rune) (rune, error) {
	if len(body) > 0 && body[0] == '#' {
		var n int
		var ok bool
		if len(body) > 1 && body[1] == 'x' {
			n, ok = xmlDigits(16, body[2:])
		} else {
			n, ok = xmlDigits(10, body[1:])
		}
		if !ok || n > 0x10FFFF || !isXMLChar(rune(n)) {
			return 0, errXML
		}
		return rune(n), nil
	}
	switch string(body) {
	case "lt":
		return '<', nil
	case "gt":
		return '>', nil
	case "amp":
		return '&', nil
	case "quot":
		return '"', nil
	case "apos":
		return '\'', nil
	}
	return 0, errXML
}

// xmlReferences replaces the character and entity references in cs.
func xmlReferences(cs []rune) ([]rune, error) {
	out := make([]rune, 0, len(cs))
	for i := 0; i < len(cs); i++ {
		if cs[i] != '&' {
			out = append(out, cs[i])
			continue
		}
		j := i + 1
		for j < len(cs) && cs[j] != ';' {
			j++
		}
		if j == len(cs) {
			return nil, errXML
		}
		c, err := xmlReference(cs[i+1 : j])
		if err != nil {
			return nil, err
		}
		out = append(out, c)
		i = j
	}
	return out, nil
}

func (p *xmlParser) attrValue() (string, error) {
	if len(p.s) == 0 || (p.s[0] != '"' && p.s[0] != '\'') {
		return "", errXML
	}
	q := p.s[0]
	end := 1
	for end < len(p.s) && p.s[end] != q {
		end++
	}
	if end == len(p.s) {
		return "", errXML
	}
	raw := make([]rune, 0, end-1)
	for _, c := range p.s[1:end] {
		switch c {
		case '<':
			return "", errXML
		case '\t', '\n':
			c = ' '
		}
		raw = append(raw, c)
	}
	p.s = p.s[end+1:]
	v, err := xmlReferences(raw)
	return string(v), err
}

// attributes reads the attributes of a start tag up to its > or />.
func (p *xmlParser) attributes() ([]xmlAttr, error) {
	var out []xmlAttr
	for {
		before := len(p.s)
		p.skipSpaces()
		if len(p.s) > 0 && (p.s[0] == '>' || p.s[0] == '/') {
			return out, nil
		}
		if len(p.s) == before {
			return nil, errXML
		}
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		for _, a := range out {
			if a.name == n {
				return nil, errXML
			}
		}
		p.skipSpaces()
		if len(p.s) == 0 || p.s[0] != '=' {
			return nil, errXML
		}
		p.s = p.s[1:]
		p.skipSpaces()
		v, err := p.attrValue()
		if err != nil {
			return nil, err
		}
		out = append(out, xmlAttr{n, v})
	}
}

// comment reads past the --> of a comment after its <!--.
func (p *xmlParser) comment() error {
	for len(p.s) > 0 {
		if p.at("--") {
			if p.at("-->") {
				p.s = p.s[3:]
				return nil
			}
			return errXML
		}
		p.s = p.s[1:]
	}
	return errXML
}

type xmlNamespaceBinding struct{ prefix, uri string }

func xmlDeclare(env []xmlNamespaceBinding, attrs []xmlAttr) ([]xmlNamespaceBinding, error) {
	for _, a := range attrs {
		switch {
		case a.name == "xmlns":
			if a.value == xmlNamespace || a.value == xmlnsNamespace {
				return nil, errXML
			}
			env = append(env, xmlNamespaceBinding{"", a.value})
		case strings.HasPrefix(a.name, "xmlns:"):
			prefix := a.name[6:]
			if prefix == "xml" || prefix == "xmlns" || a.value == "" || a.value == xmlNamespace || a.value == xmlnsNamespace {
				return nil, errXML
			}
			env = append(env, xmlNamespaceBinding{prefix, a.value})
		}
	}
	return env, nil
}

func xmlLookup(env []xmlNamespaceBinding, prefix string) (string, bool) {
	for i := len(env) - 1; i >= 0; i-- {
		if env[i].prefix == prefix {
			return env[i].uri, true
		}
	}
	return "", false
}

// xmlExpand gives a name as ElementTree does: {URI}local in a namespace. An attribute
// without a prefix is in no namespace.
func xmlExpand(env []xmlNamespaceBinding, isElement bool, qname string) (string, error) {
	prefix, local, prefixed := strings.Cut(qname, ":")
	if !prefixed {
		if uri, ok := xmlLookup(env, ""); isElement && ok && uri != "" {
			return "{" + uri + "}" + qname, nil
		}
		return qname, nil
	}
	if prefix == "xml" {
		return "{" + xmlNamespace + "}" + local, nil
	}
	if uri, ok := xmlLookup(env, prefix); ok {
		return "{" + uri + "}" + local, nil
	}
	return "", errXML
}

func addXMLData(n *xmlNode, d []rune) {
	if len(d) == 0 {
		return
	}
	if len(n.children) == 0 {
		n.text += string(d)
		n.hasText = true
	} else {
		last := n.children[len(n.children)-1]
		last.tail += string(d)
		last.hasTail = true
	}
}

const maxXMLDepth = 4096

// element reads an element after its <.
func (p *xmlParser) element(env []xmlNamespaceBinding) (*xmlNode, error) {
	if p.depth++; p.depth > maxXMLDepth {
		return nil, errXML
	}
	defer func() { p.depth-- }()
	qname, err := p.name()
	if err != nil {
		return nil, err
	}
	raw, err := p.attributes()
	if err != nil {
		return nil, err
	}
	env, err = xmlDeclare(env, raw)
	if err != nil {
		return nil, err
	}
	tag, err := xmlExpand(env, true, qname)
	if err != nil {
		return nil, err
	}
	n := &xmlNode{tag: tag}
	for _, a := range raw {
		if a.name == "xmlns" || strings.HasPrefix(a.name, "xmlns:") {
			continue
		}
		name, err := xmlExpand(env, false, a.name)
		if err != nil {
			return nil, err
		}
		for _, b := range n.attrs {
			if b.name == name {
				return nil, errXML
			}
		}
		n.attrs = append(n.attrs, xmlAttr{name, a.value})
	}
	if p.at("/>") {
		p.s = p.s[2:]
		return n, nil
	}
	if !p.at(">") {
		return nil, errXML
	}
	p.s = p.s[1:]
	for {
		switch {
		case p.at("</"):
			p.s = p.s[2:]
			end, err := p.name()
			if err != nil || end != qname {
				return nil, errXML
			}
			p.skipSpaces()
			if !p.at(">") {
				return nil, errXML
			}
			p.s = p.s[1:]
			return n, nil
		case p.at("<!--"):
			p.s = p.s[4:]
			if err := p.comment(); err != nil {
				return nil, err
			}
		case p.at("<![CDATA["):
			p.s = p.s[9:]
			end := -1
			for i := 0; i+3 <= len(p.s); i++ {
				if p.s[i] == ']' && p.s[i+1] == ']' && p.s[i+2] == '>' {
					end = i
					break
				}
			}
			if end < 0 {
				return nil, errXML
			}
			addXMLData(n, p.s[:end])
			p.s = p.s[end+3:]
		case p.at("<!"), p.at("<?"):
			return nil, errXML
		case p.at("<"):
			p.s = p.s[1:]
			child, err := p.element(env)
			if err != nil {
				return nil, err
			}
			n.children = append(n.children, child)
		case len(p.s) == 0:
			return nil, errXML
		default:
			end := 0
			for end < len(p.s) && p.s[end] != '<' {
				end++
			}
			raw := p.s[:end]
			if strings.Contains(string(raw), "]]>") {
				return nil, errXML
			}
			d, err := xmlReferences(raw)
			if err != nil {
				return nil, err
			}
			addXMLData(n, d)
			p.s = p.s[end:]
		}
	}
}

// misc skips white space and comments outside the root element.
func (p *xmlParser) misc() error {
	for {
		p.skipSpaces()
		if !p.at("<!--") {
			return nil
		}
		p.s = p.s[4:]
		if err := p.comment(); err != nil {
			return err
		}
	}
}

func (p *xmlParser) declValue() (string, error) {
	if len(p.s) == 0 || (p.s[0] != '"' && p.s[0] != '\'') {
		return "", errXML
	}
	q := p.s[0]
	for i := 1; i < len(p.s); i++ {
		if p.s[i] == q {
			v := string(p.s[1:i])
			p.s = p.s[i+1:]
			return v, nil
		}
	}
	return "", errXML
}

// pseudoAttr reads ` key = "value"` of the declaration; ok is false when key does not
// follow white space there.
func (p *xmlParser) pseudoAttr(key string) (string, bool, error) {
	saved := p.s
	p.skipSpaces()
	if len(p.s) == len(saved) || !p.at(key) {
		p.s = saved
		return "", false, nil
	}
	p.s = p.s[len(key):]
	p.skipSpaces()
	if !p.at("=") {
		return "", true, errXML
	}
	p.s = p.s[1:]
	p.skipSpaces()
	v, err := p.declValue()
	return v, true, err
}

// declaration reads the XML declaration after <?xml.
func (p *xmlParser) declaration() error {
	version, ok, err := p.pseudoAttr("version")
	if err != nil || !ok || version != "1.0" {
		return errXML
	}
	if enc, ok, err := p.pseudoAttr("encoding"); err != nil || (ok && strings.ToLower(enc) != "utf-8") {
		return errXML
	}
	if v, ok, err := p.pseudoAttr("standalone"); err != nil || (ok && v != "yes" && v != "no") {
		return errXML
	}
	p.skipSpaces()
	if !p.at("?>") {
		return errXML
	}
	p.s = p.s[2:]
	return nil
}

// parseXML parses a whole document as ElementTree.fromstring does and returns its root.
func parseXML(text string) (*xmlNode, error) {
	if !utf8.ValidString(text) {
		return nil, errXML
	}
	var cs []rune
	in := []rune(text)
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c == '\r' {
			if i+1 < len(in) && in[i+1] == '\n' {
				i++
			}
			c = '\n'
		}
		if !isXMLChar(c) {
			return nil, errXML
		}
		cs = append(cs, c)
	}
	p := &xmlParser{s: cs}
	if p.at("<?xml") && len(p.s) > 5 {
		if !xmlSpace(p.s[5]) {
			return nil, errXML
		}
		p.s = p.s[5:]
		if err := p.declaration(); err != nil {
			return nil, err
		}
	}
	if err := p.misc(); err != nil {
		return nil, err
	}
	if p.at("<!DOCTYPE") && len(p.s) > 9 && xmlSpace(p.s[9]) {
		p.s = p.s[9:]
		p.skipSpaces()
		if _, err := p.name(); err != nil {
			return nil, err
		}
		p.skipSpaces()
		if !p.at(">") {
			return nil, errXML
		}
		p.s = p.s[1:]
		if err := p.misc(); err != nil {
			return nil, err
		}
	}
	if p.at("<!") || p.at("<?") || !p.at("<") {
		return nil, errXML
	}
	p.s = p.s[1:]
	root, err := p.element(nil)
	if err != nil {
		return nil, err
	}
	if err := p.misc(); err != nil {
		return nil, err
	}
	if len(p.s) != 0 {
		return nil, errXML
	}
	return root, nil
}

// get returns an attribute's value and whether the element has it.
func (n *xmlNode) get(name string) (string, bool) {
	for _, a := range n.attrs {
		if a.name == name {
			return a.value, true
		}
	}
	return "", false
}

func (n *xmlNode) getDefault(name, def string) string {
	if v, ok := n.get(name); ok {
		return v
	}
	return def
}

// iter lists the element and its descendants named tag, in document order.
func (n *xmlNode) iter(tag string, out []*xmlNode) []*xmlNode {
	if n.tag == tag {
		out = append(out, n)
	}
	for _, c := range n.children {
		out = c.iter(tag, out)
	}
	return out
}

// findAll follows a path of child names ("Payload/Root").
func (n *xmlNode) findAll(path string) []*xmlNode {
	level := []*xmlNode{n}
	for _, step := range strings.Split(path, "/") {
		var next []*xmlNode
		for _, e := range level {
			for _, c := range e.children {
				if c.tag == step {
					next = append(next, c)
				}
			}
		}
		level = next
	}
	return level
}

func (n *xmlNode) find(path string) *xmlNode {
	if all := n.findAll(path); len(all) > 0 {
		return all[0]
	}
	return nil
}
