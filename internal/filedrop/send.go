package filedrop

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Progress is called with bytes sent so far and the total.
type Progress func(sent, total int64)

type progressReader struct {
	r     io.Reader
	sent  int64
	total int64
	cb    Progress
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.sent += int64(n)
	if p.cb != nil && n > 0 {
		p.cb(p.sent, p.total)
	}
	return n, err
}

func baseURL(host string, port int) string {
	return "http://" + net.JoinHostPort(host, strconv.Itoa(port))
}

func dropClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		Proxy:       nil,
	}}
}

func explain(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	msg := strings.TrimSpace(string(b))
	if resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("peer refused the transfer (%s); it only accepts files from your own account's devices", msg)
	}
	return fmt.Errorf("peer replied %s: %s", resp.Status, msg)
}

// SendFile uploads one file to host:port and returns the name the peer stored it under.
func SendFile(ctx context.Context, host string, port int, file string, cb Progress) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return "", fmt.Errorf("%s is a directory", file)
	}
	return Send(ctx, host, port, filepath.Base(file), st.Size(), f, cb)
}

// Send uploads size bytes from r under name and returns the stored name.
func Send(ctx context.Context, host string, port int, name string, size int64, r io.Reader, cb Progress) (string, error) {
	u := baseURL(host, port) + "/drop/" + url.PathEscape(name)
	body := &progressReader{r: r, total: size, cb: cb}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, body)
	if err != nil {
		return "", err
	}
	req.ContentLength = size
	if size == 0 {
		req.Body = http.NoBody
	}
	resp, err := dropClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("cannot reach %s (is the peer online and running burrow up?): %w", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return "", explain(resp)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return strings.TrimSpace(string(b)), nil
}

// SendClip posts clipboard text to host:port.
func SendClip(ctx context.Context, host string, port int, text string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL(host, port)+"/clip", strings.NewReader(text))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp, err := dropClient().Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach %s (is the peer online and running burrow up?): %w", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return explain(resp)
	}
	return nil
}
