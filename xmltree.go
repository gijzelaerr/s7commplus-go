package s7commplus

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// xmlNode is an element of a parsed XML document, kept the way Python's ElementTree
// keeps it: the character data before the first child is its text.
type xmlNode struct {
	tag      string
	attrs    []xml.Attr
	text     string
	hasText  bool
	children []*xmlNode
}

func xmlName(n xml.Name) string {
	if n.Space == "" {
		return n.Local
	}
	return "{" + n.Space + "}" + n.Local
}

// parseXML parses a whole document; anything but whitespace, comments and processing
// instructions after the root element is an error, as in ElementTree.fromstring.
func parseXML(text string) (*xmlNode, error) {
	d := xml.NewDecoder(strings.NewReader(text))
	d.Strict = true
	var root *xmlNode
	var stack []*xmlNode
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if root != nil && len(stack) == 0 {
				return nil, errors.New("junk after document element")
			}
			n := &xmlNode{tag: xmlName(t.Name), attrs: t.Attr}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, n)
			} else {
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if strings.TrimSpace(string(t)) != "" {
					return nil, errors.New("text outside the document element")
				}
				continue
			}
			n := stack[len(stack)-1]
			if len(n.children) == 0 && len(t) > 0 {
				n.text += string(t)
				n.hasText = true
			}
		}
	}
	if root == nil {
		return nil, errors.New("no element found")
	}
	if len(stack) > 0 {
		return nil, fmt.Errorf("unclosed element %s", stack[len(stack)-1].tag)
	}
	return root, nil
}

// get returns an attribute's value and whether the element has it.
func (n *xmlNode) get(name string) (string, bool) {
	for _, a := range n.attrs {
		if xmlName(a.Name) == name {
			return a.Value, true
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
