import Foundation
import Darwin

@main
private enum Main {
    static func main() {
        guard CommandLine.arguments.count == 2,
              let seconds = UInt32(CommandLine.arguments[1]),
              seconds <= 30 else {
            exit(2)
        }
        signal(SIGTERM, SIG_IGN)
        print("ignoring-term")
        fflush(stdout)
        sleep(seconds)
    }
}
