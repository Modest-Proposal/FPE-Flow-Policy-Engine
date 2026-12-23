// SPDX-License-Identifier: Apache-2.0
package static

import "embed"

// FS embeds the standalone shell HTML, CSS, and LuCI compatibility shim.
//
//go:embed index.html shell.css luci-shim.js
var FS embed.FS
