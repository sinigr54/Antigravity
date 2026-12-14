import Foundation

// Hold the second target after preflight. The transaction must undo the first swap.
@main
struct RollbackTest {
    static func main() throws {
        let targets = try CommandLine.arguments.dropFirst().map { try Target(URL(fileURLWithPath: $0)) }
        let plans = try targets.compactMap { try Plan.inspect($0, "apply") }
        try check(plans.count == 2, "Expected two fresh fixtures")
        let held = try FileHandle(forReadingFrom: targets[1].backend)
        defer { try? held.close() }
        do {
            try execute(plans)
            throw Failure("Unexpected success")
        } catch let error as Failure {
            guard error.description.contains("занят"),
                  error.description.contains("Предыдущие изменения отменены") else { throw error }
        }
        for plan in plans {
            try check(try fingerprint(plan.target.root) == plan.before, "Rollback failed")
        }
    }
}
