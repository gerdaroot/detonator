// Detonate.swift — macOS client for the detonator sandbox.
//
// Submits a sample to the Python orchestrator (which drives the disposable
// Linux container) and renders the verdict as a coloured terminal card.
// Build: swiftc -O -o detonate client/Detonate.swift
// Use:   ./detonate <sample>                 # run the full pipeline
//        ./detonate --report report.json     # just render an existing report
//
// Foundation only; no third-party dependencies.

import Foundation

// MARK: - Report model (matches orchestrator/detonate.py --json output)

struct Evidence: Codable {
    let pid: Int
    let syscall: String
    let path: String?
}

struct Finding: Codable {
    let id: String
    let title: String
    let severity: String
    let score: Int
    let hits: Int
    let evidence: [Evidence]
}

struct Report: Codable {
    let sample: String
    let verdict: String
    let score: Int
    let event_count: Int
    let syscall_summary: [String: Int]
    let findings: [Finding]
    let monitor_log: String
    let malformed_lines: Int
}

// MARK: - ANSI helpers

enum Ansi {
    static let reset = "\u{1B}[0m", bold = "\u{1B}[1m", dim = "\u{1B}[2m"
    static let red = "\u{1B}[31m", green = "\u{1B}[32m", yellow = "\u{1B}[33m"
    static let orange = "\u{1B}[38;5;208m", grey = "\u{1B}[90m", cyan = "\u{1B}[36m"
}

func color(forVerdict v: String) -> String {
    switch v {
    case "MALICIOUS":  return Ansi.red
    case "SUSPICIOUS": return Ansi.orange
    default:           return Ansi.green
    }
}

func color(forSeverity s: String) -> String {
    switch s {
    case "critical": return Ansi.red
    case "high":     return Ansi.orange
    case "medium":   return Ansi.yellow
    default:         return Ansi.grey
    }
}

// MARK: - Rendering

func render(_ r: Report) {
    let vc = color(forVerdict: r.verdict)
    let mark = r.verdict == "MALICIOUS" ? "🔴" : (r.verdict == "SUSPICIOUS" ? "🟠" : "🟢")

    // score bar
    let filled = max(0, min(20, r.score / 5))
    let bar = String(repeating: "█", count: filled) + String(repeating: "░", count: 20 - filled)

    print("")
    print("  \(Ansi.bold)detonator report\(Ansi.reset)  \(Ansi.dim)· \(r.sample)\(Ansi.reset)")
    print("  ┌──────────────────────────────────────────────────────────┐")
    print("  │ \(mark)  \(vc)\(Ansi.bold)\(r.verdict.padding(toLength: 11, withPad: " ", startingAt: 0))\(Ansi.reset)"
          + "  \(vc)\(bar)\(Ansi.reset) \(r.score)/100        │")
    print("  └──────────────────────────────────────────────────────────┘")
    print("  \(Ansi.dim)\(r.event_count) syscalls observed"
          + (r.malformed_lines > 0 ? ", \(r.malformed_lines) malformed" : "") + "\(Ansi.reset)")

    // top syscalls
    let top = r.syscall_summary.sorted { $0.value > $1.value }.prefix(8)
    let topStr = top.map { "\($0.key)×\($0.value)" }.joined(separator: "  ")
    print("  \(Ansi.dim)top:\(Ansi.reset) \(topStr)")

    if r.findings.isEmpty {
        print("\n  \(Ansi.green)no behavioural findings.\(Ansi.reset)\n")
        return
    }
    print("\n  \(Ansi.bold)behavioural findings\(Ansi.reset)")
    for f in r.findings {
        let sc = color(forSeverity: f.severity)
        let tag = f.severity.uppercased().padding(toLength: 8, withPad: " ", startingAt: 0)
        print("  \(sc)▊\(Ansi.reset) [\(sc)\(tag)\(Ansi.reset)] \(f.title)  \(Ansi.dim)+\(f.score), \(f.hits) hit(s)\(Ansi.reset)")
        for ev in f.evidence.prefix(3) {
            let detail = ev.path ?? ""
            print("      \(Ansi.grey)└ \(ev.syscall) \(detail)\(Ansi.reset)")
        }
    }
    if !r.monitor_log.isEmpty {
        print("\n  \(Ansi.dim)monitor: \(r.monitor_log)\(Ansi.reset)")
    }
    print("")
}

// MARK: - Pipeline driver

func runOrchestrator(sample: String) -> Data? {
    let tmp = NSTemporaryDirectory() + "detonate_\(UUID().uuidString).json"
    let here = URL(fileURLWithPath: CommandLine.arguments[0])
        .deletingLastPathComponent().deletingLastPathComponent()
    let script = here.appendingPathComponent("orchestrator/detonate.py").path

    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    proc.arguments = ["python3", script, sample, "--json", tmp]
    // let the orchestrator's own progress go to our stderr
    proc.standardOutput = FileHandle.nullDevice
    do {
        try proc.run(); proc.waitUntilExit()
    } catch {
        FileHandle.standardError.write("detonate: failed to launch orchestrator: \(error)\n".data(using: .utf8)!)
        return nil
    }
    return try? Data(contentsOf: URL(fileURLWithPath: tmp))
}

// MARK: - Main

let args = CommandLine.arguments
guard args.count >= 2 else {
    print("usage: detonate <sample> | detonate --report <report.json>")
    exit(2)
}

var data: Data?
if args[1] == "--report", args.count >= 3 {
    data = try? Data(contentsOf: URL(fileURLWithPath: args[2]))
} else {
    print("  \(Ansi.dim)detonating \(args[1]) in sandbox…\(Ansi.reset)")
    data = runOrchestrator(sample: args[1])
}

guard let d = data else {
    FileHandle.standardError.write("detonate: no report produced\n".data(using: .utf8)!)
    exit(1)
}
do {
    let report = try JSONDecoder().decode(Report.self, from: d)
    render(report)
    exit(report.verdict == "MALICIOUS" ? 1 : 0)
} catch {
    FileHandle.standardError.write("detonate: cannot parse report: \(error)\n".data(using: .utf8)!)
    exit(1)
}
