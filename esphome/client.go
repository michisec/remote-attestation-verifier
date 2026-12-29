package esphome

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// message types from api.proto
const (
	helloRequest       = 1
	helloResponse      = 2
	disconnectRequest  = 5
	disconnectResponse = 6
	pingRequest        = 7
	pingResponse       = 8
	listRequest        = 11
	listDone           = 19
	subscribeEvents    = 34
	eventMessage       = 35
	listService        = 41
	executeService     = 42
)

const DefaultPort = "6053"

type Client struct {
	Name    string
	Version string // ESPHome version, may be empty

	conn     net.Conn
	t        transport
	services map[string]uint32
}

// SplitAddress separates host and port. IPv6 addresses only need brackets if a port follows.
func SplitAddress(address string) (host, port string) {
	if host, port, err := net.SplitHostPort(address); err == nil {
		return host, cmp.Or(port, DefaultPort)
	}
	return strings.TrimSuffix(strings.TrimPrefix(address, "["), "]"), DefaultPort
}

// Dial connects. Without a key the connection is not encrypted.
func Dial(ctx context.Context, address, key string) (*Client, error) {
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(SplitAddress(address)))
	if err != nil {
		return nil, err
	}
	c := &Client{conn: conn}
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := c.login(key); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) login(key string) error {
	r := bufio.NewReader(c.conn)
	c.t = plain{c.conn, r}
	if key != "" {
		e, err := newEncrypted(c.conn, r, key)
		if err != nil {
			return err
		}
		c.t = e
	}
	var hello []byte
	hello = appendString(hello, 1, "attctl")
	hello = appendVarint(hello, 2, 1)
	hello = appendVarint(hello, 3, 10)
	if err := c.t.send(helloRequest, hello); err != nil {
		return err
	}
	body, err := c.wait(helloResponse)
	if err != nil {
		return err
	}
	return fields(body, func(n protowire.Number, v value) {
		switch n {
		case 3: // server_info: "2026.12.2", older releases send "name (esphome v2026.12.2)"
			c.Version = string(v.bytes)
			if _, rest, ok := strings.Cut(c.Version, "(esphome v"); ok {
				c.Version, _, _ = strings.Cut(rest, ")")
			}
		case 4:
			c.Name = string(v.bytes)
		}
	})
}

func (c *Client) Close() error {
	c.t.send(disconnectRequest, nil)
	return c.conn.Close()
}

func (c *Client) wait(kind uint32) ([]byte, error) {
	for {
		got, body, err := c.t.receive()
		if err != nil {
			return nil, err
		}
		switch got {
		case kind:
			return body, nil
		case pingRequest:
			if err := c.t.send(pingResponse, nil); err != nil {
				return nil, err
			}
		case disconnectRequest:
			c.t.send(disconnectResponse, nil)
			return nil, errors.New("the device closed the connection")
		}
	}
}

func (c *Client) loadServices() error {
	if err := c.t.send(listRequest, nil); err != nil {
		return err
	}
	c.services = map[string]uint32{}
	for {
		kind, body, err := c.t.receive()
		if err != nil {
			return err
		}
		switch kind {
		case listDone:
			return c.t.send(subscribeEvents, nil)
		case pingRequest:
			if err := c.t.send(pingResponse, nil); err != nil {
				return err
			}
		case listService:
			var name string
			var key uint32
			if err := fields(body, func(n protowire.Number, v value) {
				switch n {
				case 1:
					name = string(v.bytes)
				case 2:
					key = uint32(v.number)
				}
			}); err != nil {
				return err
			}
			c.services[name] = key
		}
	}
}

func (c *Client) Call(action, event string, timeout time.Duration, args ...string) (map[string]string, error) {
	c.conn.SetDeadline(time.Now().Add(timeout))
	if c.services == nil {
		if err := c.loadServices(); err != nil {
			return nil, err
		}
	}
	key, ok := c.services[action]
	if !ok {
		return nil, fmt.Errorf("the device does not know the action %q. Is it running firmware with 'attestation:'?", action)
	}
	request := protowire.AppendFixed32(protowire.AppendTag(nil, 1, protowire.Fixed32Type), key)
	for _, a := range args {
		request = appendBytes(request, 2, appendString(nil, 4, a))
	}
	if err := c.t.send(executeService, request); err != nil {
		return nil, err
	}
	for {
		body, err := c.wait(eventMessage)
		if err != nil {
			return nil, err
		}
		name, data, err := parseEvent(body)
		if err != nil {
			return nil, err
		}
		if name != event {
			continue
		}
		if text, failed := data["error"]; failed {
			return nil, fmt.Errorf("the device reports: %s", text)
		}
		return data, nil
	}
}

func parseEvent(body []byte) (string, map[string]string, error) {
	var name string
	var isEvent bool
	var entries [][]byte
	data := map[string]string{}
	err := fields(body, func(n protowire.Number, v value) {
		switch n {
		case 1:
			name = string(v.bytes)
		case 2:
			entries = append(entries, v.bytes)
		case 5:
			isEvent = v.number != 0
		}
	})
	for _, entry := range entries {
		var key, text string
		if err == nil {
			err = fields(entry, func(n protowire.Number, v value) {
				switch n {
				case 1:
					key = string(v.bytes)
				case 2:
					text = string(v.bytes)
				}
			})
		}
		data[key] = text
	}
	if !isEvent {
		name = ""
	}
	return name, data, err
}
