import Foundation

/// Fetches feeds over HTTPS and decodes them.
///
/// The client keeps App Transport Security on: every request goes to an
/// `https` URL and a plain `http` link is upgraded or rejected.
public actor FeedClient {
    public enum ClientError: Error {
        case insecureURL(String)
        case status(Int)
        case decoding(String)
    }

    private let session: URLSession
    private let decoder = JSONDecoder()
    private var inFlight: [URL: Task<Feed, Error>] = [:]

    public init(session: URLSession = .shared) {
        self.session = session
        decoder.dateDecodingStrategy = .iso8601
    }

    /// Upgrades `http` links to `https`; any other scheme is an error.
    static func secured(_ url: URL) throws -> URL {
        guard var parts = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw ClientError.insecureURL(url.absoluteString)
        }
        switch parts.scheme?.lowercased() {
        case "https":
            return url
        case "http":
            parts.scheme = "https"
            guard let upgraded = parts.url else {
                throw ClientError.insecureURL(url.absoluteString)
            }
            return upgraded
        default:
            throw ClientError.insecureURL(url.absoluteString)
        }
    }

    /// Fetches a feed; concurrent calls for the same URL share one request.
    public func fetch(_ url: URL) async throws -> Feed {
        let target = try Self.secured(url)
        if let running = inFlight[target] {
            return try await running.value
        }
        let task = Task { () throws -> Feed in
            let (data, response) = try await session.data(from: target)
            if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                throw ClientError.status(http.statusCode)
            }
            do {
                return try decoder.decode(Feed.self, from: data)
            } catch {
                throw ClientError.decoding(String(describing: error))
            }
        }
        inFlight[target] = task
        defer { inFlight[target] = nil }
        return try await task.value
    }

    /// Fetches several feeds and keeps the ones that loaded.
    public func fetchAll(_ urls: [URL]) async -> [Feed] {
        await withTaskGroup(of: Feed?.self) { group in
            for url in urls {
                group.addTask { try? await self.fetch(url) }
            }
            var feeds: [Feed] = []
            for await feed in group {
                if let feed { feeds.append(feed) }
            }
            return feeds.sorted { $0.title < $1.title }
        }
    }
}

/// Parses `Retry-After` headers (seconds or an HTTP date).
enum RetryAfter {
    private static let formatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        return formatter
    }()

    static func delay(from header: String?, now: Date = Date()) -> TimeInterval? {
        guard let header = header?.trimmingCharacters(in: .whitespaces), !header.isEmpty else {
            return nil
        }
        if let seconds = TimeInterval(header), seconds >= 0 {
            return min(seconds, 3600)
        }
        if let date = formatter.date(from: header) {
            return max(0, date.timeIntervalSince(now))
        }
        return nil
    }
}

/// A literal pattern compiled once; a failure here is a programmer error
/// and is reported with a message rather than through `try!`.
let entryIDPattern: NSRegularExpression = {
    do {
        return try NSRegularExpression(pattern: #"^[a-z0-9][a-z0-9-]{0,63}$"#)
    } catch {
        preconditionFailure("invalid entry id pattern: \(error)")
    }
}()

func isValidEntryID(_ id: String) -> Bool {
    let range = NSRange(id.startIndex..., in: id)
    return entryIDPattern.firstMatch(in: id, range: range) != nil
}
