package web

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
)

const statusAPI = "https://status.example.com/api/v1"

var page = template.Must(template.New("page").Parse(pageTemplate))

// Status proxies one component's status from a fixed host.
func Status(w http.ResponseWriter, r *http.Request) {
	component := url.PathEscape(r.URL.Query().Get("component"))
	resp, err := http.Get(fmt.Sprintf("https://status.example.com/api/v1/components/%s", component))
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}

// Login sends the user to the login page and back to a local path.
func Login(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusFound)
}

// Page renders the page template with request values as data only.
func Page(w http.ResponseWriter, r *http.Request) {
	_ = page.Execute(w, map[string]string{"Name": r.FormValue("name")})
}

const pageTemplate = `<h1>Hello {{.Name}}</h1>`
