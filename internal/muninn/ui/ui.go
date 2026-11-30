// Package ui is the drakkar-muninn web page: plain files, no external resource.
package ui

import "embed"

//go:embed index.html app.js style.css
var FS embed.FS
