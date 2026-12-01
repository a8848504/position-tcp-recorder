# Verification

## 1.7.0

Gateway parser and original tests are preserved from gateway-module-analyzer
`34a59dfc96a572c0f888d0c0163f2e096fe9872f`, with only the package renamed.
Added integration tests parse split ETHE frames across mixed PCAP/PCAPNG files,
compare the full result with the original Session API, and check retransmission
deduplication, destination filtering, streaming progress, cancellation, corruption
and incomplete-data warnings.

Native Windows tests cover three-tab isolation and recording selection,
mutual exclusion of capture and gateway operations, gateway MAC/address/SIM/type
and module cells, exact 40% classification (including uint64 limits), real native
custom-draw colors and a 40,022-byte first-frame dialog without truncation.
The dialog is exercised only in the test runner, not on the user's desktop.

System gateway sampling reuses the recorder's capture/save/conversion functions;
the existing real Windows session and on-demand conversion tests continue to run.
The optional Npcap sampler requires separate field acceptance with Npcap and real
hardware. Ordinary save/roll still does not invoke protocol analysis. No field
captures are published.

## 1.6.0

Saving and rolling now only commit raw capture files and manifests. Converter, mergecap, TCP reassembly and report generation are only reached through explicit selected-record actions. Tests cover keeping the active collector while publishing closed files, preserving historical segments, natural file ordering, raw-save-only behavior, and ownership after a failed switch.

Opt-in Windows tests exercise real Netsh and Pktmon sessions and rotate their ETL output without restarting the session. Native Win32 tests verify tab isolation, selection preservation and disabled analysis without a selection. System rotation does not imply lossless hardware capture; file boundaries, ETW packet loss and target Windows versions still require field acceptance.

## 1.5.0

Added real TCP listener restart tests for restarting before continue, continuing before server startup, multiple independent reconnecting sessions, cancellation while both paused and reconnecting, and preserving the remaining timeline. A controlled Conn tests a partial Write returning both bytes and an error, so already-written prefixes are not replayed. The existing event integrity pass now counts remaining payload events and respects cancellation; closing after the final payload does not require reconnection.

Reconnect retries have no fixed overall timeout; users can stop at any time. Successful writes are local transport acceptance, not business delivery acknowledgments. Actual field behavior still requires the target service's protocol and state handling.

## 1.4.1

Automated checks cover TCP reassembly, binary payload preservation, multiple connections, CRC/event validation, cancellation, pause/resume timeline at original and double speed, no reconnect on pause, stop while paused, update version comparison, download progress, fallback, cancellation and SHA-256 failure.

GitHub Actions runs Go tests and vet on Windows, builds the native desktop application and verifies that its main window opens. Release builds include the pinned Wireshark and etl2pcapng components.

Actual hardware traffic, long captures, system capture drivers, administrator elevation, visual layout and a real in-place update should also be accepted on the target Windows machine using WINDOWS-VALIDATION.md. Successful cross-compilation is not proof of field capture behavior. No field captures are included in this repository or release.
