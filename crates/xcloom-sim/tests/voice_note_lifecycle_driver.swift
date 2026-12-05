// Drives `XCLoomVoiceNoteLifecycle` (compiled from the real agent source) with a recorder that
// writes real files and a backend that counts session activations, then prints one JSON object.
// Usage: driver <empty scratch directory>
import Foundation

final class FileRecorder: XCLoomVoiceNoteRecording {
    let url: URL
    let startSucceeds: Bool
    var currentTime: TimeInterval = 0
    var stopped = false

    init(url: URL, startSucceeds: Bool) {
        self.url = url
        self.startSucceeds = startSucceeds
    }

    func record() -> Bool {
        // A failed start can still leave a partial file behind, as AVAudioRecorder can.
        FileManager.default.createFile(atPath: url.path, contents: Data("aac:\(url.lastPathComponent)".utf8))
        currentTime = 2.5
        return startSucceeds
    }

    func stop() {
        stopped = true
    }
}

final class CountingBackend: XCLoomVoiceNoteAudioBackend {
    var activations = 0
    var restores = 0
    var failActivation = false
    var failRecord = false
    var recorders: [FileRecorder] = []

    var sessionBalanced: Bool { activations == restores }

    func activateSession() throws {
        activations += 1
        if failActivation {
            throw NSError(domain: "driver", code: 1, userInfo: [NSLocalizedDescriptionKey: "activation refused"])
        }
    }

    func restoreSession() {
        restores += 1
    }

    func makeRecorder(url: URL) throws -> XCLoomVoiceNoteRecording {
        let recorder = FileRecorder(url: url, startSucceeds: !failRecord)
        recorders.append(recorder)
        return recorder
    }
}

@main
struct VoiceNoteLifecycleDriver {
    static func files(in dir: URL) -> Int {
        ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).count
    }

    static func scratch(_ root: URL, _ name: String) -> URL {
        let dir = root.appendingPathComponent(name, isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static func main() throws {
        let root = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        var out: [String: Any] = [:]

        // Start twice: one file remains, the first recorder was stopped, one session is open.
        do {
            let dir = scratch(root, "start_twice")
            let backend = CountingBackend()
            let notes = XCLoomVoiceNoteLifecycle(backend: backend, directory: dir)
            try notes.transition(to: .recording)
            try notes.transition(to: .recording)
            out["start_twice_files"] = files(in: dir)
            out["start_twice_first_stopped"] = backend.recorders.first?.stopped ?? false
            out["start_twice_open_sessions"] = backend.activations - backend.restores
            try notes.transition(to: .discarded)
            out["start_twice_files_after_discard"] = files(in: dir)
            out["start_twice_session_balanced"] = backend.sessionBalanced
        }

        // Cancel while recording, and cancel a finished recording: no file, session restored.
        do {
            let dir = scratch(root, "cancel")
            let backend = CountingBackend()
            let notes = XCLoomVoiceNoteLifecycle(backend: backend, directory: dir)
            try notes.transition(to: .recording)
            try notes.transition(to: .discarded)
            out["cancel_recording_files"] = files(in: dir)
            try notes.transition(to: .recording)
            try notes.transition(to: .recorded)
            out["recorded_keeps_file"] = files(in: dir)
            out["recorded_session_balanced"] = backend.sessionBalanced
            try notes.transition(to: .discarded)
            out["cancel_recorded_files"] = files(in: dir)
            out["cancel_session_balanced"] = backend.sessionBalanced
            out["cancel_phase_idle"] = notes.phase == .idle
        }

        // Send while still recording: stops, returns the bytes, deletes the file.
        do {
            let dir = scratch(root, "send")
            let backend = CountingBackend()
            let notes = XCLoomVoiceNoteLifecycle(backend: backend, directory: dir)
            try notes.transition(to: .recording)
            let data = try notes.transition(to: .sent)
            out["send_bytes"] = data?.count ?? 0
            out["send_files"] = files(in: dir)
            out["send_session_balanced"] = backend.sessionBalanced
            out["send_again_is_nil"] = (try notes.transition(to: .sent)) == nil
        }

        // Failed starts: no file and the session is put back.
        do {
            let dir = scratch(root, "failed_start")
            let backend = CountingBackend()
            let notes = XCLoomVoiceNoteLifecycle(backend: backend, directory: dir)
            backend.failActivation = true
            out["activation_failure_threw"] = (try? notes.transition(to: .recording)) == nil
            backend.failActivation = false
            backend.failRecord = true
            out["record_failure_threw"] = (try? notes.transition(to: .recording)) == nil
            out["failed_start_files"] = files(in: dir)
            out["failed_start_session_balanced"] = backend.sessionBalanced
            out["failed_start_phase_idle"] = notes.phase == .idle
        }

        // Dropping the lifecycle mid-recording cleans up as well.
        do {
            let dir = scratch(root, "released")
            let backend = CountingBackend()
            var notes: XCLoomVoiceNoteLifecycle? = XCLoomVoiceNoteLifecycle(backend: backend, directory: dir)
            try notes?.transition(to: .recording)
            notes = nil
            out["released_files"] = files(in: dir)
            out["released_session_balanced"] = backend.sessionBalanced
        }

        let json = try JSONSerialization.data(withJSONObject: out, options: [.sortedKeys])
        print(String(decoding: json, as: UTF8.self))
    }
}
