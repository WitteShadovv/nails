// A part of our restic, see default.nix. A storage place can also be a folder in an ordinary cloud
// (WebDAV). This turns each question for a restic server into the same one for a cloud.
package rest

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

const half = ".half"

type dav struct {
	http.RoundTripper
	top *url.URL
}

// The server says itself which kind it is. One lost answer does not make a restic server of a cloud.
func either(rt http.RoundTripper, top *url.URL) http.RoundTripper {
	req := &http.Request{Method: "OPTIONS", URL: top, Header: http.Header{}}
	for range 5 {
		resp, err := (&http.Client{Transport: rt}).Do(req)
		if err == nil && drainAndClose(resp) == nil && resp.StatusCode < http.StatusTooManyRequests {
			if resp.Header.Get("DAV") != "" {
				return &dav{rt, top}
			}
			break
		}
		time.Sleep(time.Second)
	}
	return rt
}

func (d *dav) RoundTrip(req *http.Request) (*http.Response, error) {
	ask := func(method string, at *url.URL, key, value string) (*http.Response, error) {
		head := http.Header{"Authorization": req.Header["Authorization"], key: {value}}
		r := &http.Request{Method: method, URL: at, Header: head}
		return d.RoundTripper.RoundTrip(r.WithContext(req.Context()))
	}
	remove := func(at *url.URL) {
		if gone, err := ask("DELETE", at, "Depth", "infinity"); err == nil {
			_ = drainAndClose(gone)
		}
	}
	resp, err := (*http.Response)(nil), error(nil)
	switch {
	case req.URL.RawQuery != "": // a new place
		for _, folder := range []string{"", "data", "index", "keys", "locks", "snapshots"} {
			if resp, err = ask("MKCOL", d.top.JoinPath(folder+"/"), "Depth", "0"); err != nil {
				return nil, err
			}
			if resp.StatusCode == http.StatusMethodNotAllowed { // it is there already
				resp.StatusCode = http.StatusOK
			}
			if resp.StatusCode/100 != 2 {
				break
			}
			_ = drainAndClose(resp)
			resp.Body = http.NoBody
		}
	case req.Method == "GET" && strings.HasSuffix(req.URL.Path, "/"):
		resp, err = ask("PROPFIND", req.URL, "Depth", "1")
		if err == nil && resp.StatusCode == http.StatusMultiStatus {
			return list(resp, func(name string) { remove(req.URL.JoinPath(name)) })
		}
	case req.Method == "POST":
		// Some servers keep the half of a file when the line breaks. So only a whole file gets its name
		r := req.Clone(req.Context())
		r.Method, r.URL = "PUT", req.URL.JoinPath("..", path.Base(req.URL.Path)+half)
		resp, err = d.RoundTripper.RoundTrip(r)
		if err == nil && resp.StatusCode/100 == 2 {
			_ = drainAndClose(resp)
			to := *req.URL
			to.User = nil
			resp, err = ask("MOVE", r.URL, "Destination", to.String())
		}
		if err == nil && resp.StatusCode/100 != 2 { // a full cloud. Without this the halves take all the room
			remove(r.URL)
		}
	default:
		resp, err = d.RoundTripper.RoundTrip(req)
	}
	if err == nil && (resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusNoContent) {
		resp.StatusCode = http.StatusOK
	}
	return resp, err
}

// The names and sizes of the files in a folder, the way a restic server says them. Halves are left out.
// One that did not grow for an hour comes from a line that broke, because restic gives up long before.
func list(resp *http.Response, remove func(string)) (*http.Response, error) {
	var found struct {
		Files []struct {
			Href string `xml:"href"`
			Size int64  `xml:"propstat>prop>getcontentlength"`
			Date string `xml:"propstat>prop>getlastmodified"`
		} `xml:"response"`
	}
	err := xml.NewDecoder(resp.Body).Decode(&found)
	if _ = drainAndClose(resp); err != nil {
		return nil, err
	}
	type file struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	files := []file{}
	now, _ := http.ParseTime(resp.Header.Get("Date"))
	for _, f := range found.Files {
		name := path.Base(f.Href)
		if len(name) == 64 {
			files = append(files, file{name, f.Size})
		} else if date, err := http.ParseTime(f.Date); strings.HasSuffix(name, half) && err == nil && now.Sub(date) > time.Hour {
			remove(name)
		}
	}
	text, err := json.Marshal(files)
	resp.StatusCode, resp.Body = http.StatusOK, io.NopCloser(bytes.NewReader(text))
	resp.Header.Set("Content-Type", ContentTypeV2)
	return resp, err
}
