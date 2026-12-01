# Gateway module analysis

Merged from https://github.com/a8848504/gateway-module-analyzer at
`34a59dfc96a572c0f888d0c0163f2e096fe9872f` by the common repository owner's request.

`report.go`, `protocol.go`, `pcap.go` and `analyze_test.go` retain the original
parser and counting rules, with only the package renamed. `live_windows.go`
adapts the original optional Npcap sampler. The unified application uses its
existing capture subsystem for driver-free Windows sampling and retains those
captures in the recording library. Saving ordinary recordings never invokes
this analyzer.

A channel is the card ID modulo 16. Channels 0–7 belong to module 1, 8–15 to
module 2. Counts are valid card observations, not unique cards. A difference
strictly greater than 40% of the larger count is abnormal. Unknown, encrypted,
incomplete and invalid data are reported separately rather than counted.
