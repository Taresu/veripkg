//go:build js && wasm

// Command veripkg-wasm compiles veripkg's verification engine and playground
// fixture generator to WebAssembly for client-side browser execution.
package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/Taresu/veripkg/internal/playground"
)

func main() {
	api := js.Global().Get("Object").New()
	api.Set("presets", js.FuncOf(handlePresets))
	api.Set("verify", js.FuncOf(handleVerify))
	api.Set("inspectKey", js.FuncOf(handleInspectKey))
	js.Global().Set("veripkgWasm", api)

	if cb := js.Global().Get("__onVeripkgWasmReady"); cb.Type() == js.TypeFunction {
		cb.Invoke()
	}

	select {}
}

func handlePresets(_ js.Value, _ []js.Value) any {
	presets, err := playground.GeneratePresets()
	if err != nil {
		return marshalJSON(map[string]string{"error": err.Error()})
	}
	return marshalJSON(presets)
}

func handleVerify(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return marshalJSON(map[string]any{"exit_code": 1, "error": "missing verification request"})
	}
	var req playground.VerifyRequest
	if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
		return marshalJSON(map[string]any{"exit_code": 1, "error": "invalid request JSON: " + err.Error()})
	}

	if len(args) >= 2 && !args[1].IsNull() && !args[1].IsUndefined() {
		u8 := js.Global().Get("Uint8Array")
		if args[1].InstanceOf(u8) {
			n := args[1].Get("length").Int()
			buf := make([]byte, n)
			js.CopyBytesToGo(buf, args[1])
			req.FileBytes = buf
		}
	}

	resp := playground.Verify(req)
	return marshalJSON(resp)
}

func handleInspectKey(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return marshalJSON(map[string]string{"error": "missing key argument"})
	}
	infos, err := playground.InspectKey(args[0].String())
	if err != nil {
		return marshalJSON(map[string]string{"error": err.Error()})
	}
	return marshalJSON(infos)
}

func marshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"error":"json marshal failed"}`
	}
	return string(b)
}
