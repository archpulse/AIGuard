package main

import (
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
)

func fetchUserData(url string) {
	// VLN-021: Go SSRF via Dynamic HTTP Request
	// User controls the URL, leading to SSRF.
	resp, err := http.Get("http://internal-api.local/v1/user?id=" + url)
	if err != nil {
		fmt.Println("Error:", err)
		return
	}
	defer resp.Body.Close()
	body, _ := ioutil.ReadAll(resp.Body)
	fmt.Println(string(body))
}

func main() {
	if len(os.Args) > 1 {
		fetchUserData(os.Args[1])
	}
}
