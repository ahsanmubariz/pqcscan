package main

import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/spf13/cobra"
)

//go:embed webui/dist/*
var webStatic embed.FS

func newWebCommand() *cobra.Command {
	port := 8080
	openBrowser := true

	cmd := &cobra.Command{
		Use:   "web",
		Short: "Open the pqcscan web dashboard in your browser",
		Long: `Start a local HTTP server and open the pqcscan interactive web
dashboard. The dashboard allows you to load scan result JSON files
and explore quantum readiness scores, findings, compliance status,
and CBOM data interactively.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWebServer(port, openBrowser)
		},
	}

	cmd.Flags().IntVarP(&port, "port", "p", 8080, "HTTP port to serve on")
	cmd.Flags().BoolVar(&openBrowser, "open", true, "automatically open browser; set --no-open to disable")

	return cmd
}

func runWebServer(port int, openBrowser bool) error {
	sub, err := fs.Sub(webStatic, "webui/dist")
	if err != nil {
		return fmt.Errorf("embed sub: %w", err)
	}

	handler := http.FileServer(http.FS(sub))
	addr := fmt.Sprintf(":%d", port)

	go func() {
		fmt.Printf("pqcscan web UI running at http://localhost%s\n", addr)
		if err := http.ListenAndServe(addr, handler); err != nil {
			fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		}
	}()

	if openBrowser {
		browseURL := fmt.Sprintf("http://localhost:%d", port)
		go func() {
			time.Sleep(1 * time.Second)
			openInBrowser(browseURL)
		}()
	}

	select {}
}

func openInBrowser(url string) {
	var cmdName string
	var args []string

	switch runtime.GOOS {
	case "linux":
		cmdName = "xdg-open"
	case "darwin":
		cmdName = "open"
	case "windows":
		cmdName = "cmd"
		args = []string{"/c", "start"}
	default:
		return
	}

	args = append(args, url)
	if err := exec.Command(cmdName, args...).Start(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to open browser: %v\n", err)
	}
}
