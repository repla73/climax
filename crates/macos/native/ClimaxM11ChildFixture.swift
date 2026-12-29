import Foundation

@main
private enum Main {
    static func main() {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        do {
            try child.run()
            child.waitUntilExit()
            print("child-created status=\(child.terminationStatus)")
        } catch {
            print("child-blocked \(error)")
        }
    }
}
