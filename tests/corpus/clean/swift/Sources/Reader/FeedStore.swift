import Foundation

/// Errors the feed store reports to its callers.
public enum FeedStoreError: Error, Equatable {
    case notFound(id: String)
    case corrupt(path: String)
    case quotaExceeded(limit: Int)
}

/// A small on-disk cache of feed entries, one JSON file per feed.
///
/// Reads and writes go through a serial queue so that callers on any thread
/// see a consistent view. Nothing here uses `try!`: a missing or damaged file
/// is an ordinary condition and is reported as a `FeedStoreError`.
public final class FeedStore: @unchecked Sendable {
    private let directory: URL
    private let queue = DispatchQueue(label: "reader.feed-store")
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder
    private let limit: Int
    private var index: [String: Date] = [:]

    public init(directory: URL, limit: Int = 500) {
        self.directory = directory
        self.limit = limit
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        self.encoder = encoder
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        self.decoder = decoder
    }

    private func fileURL(for id: String) -> URL {
        let safe = id.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "feed"
        return directory.appendingPathComponent("\(safe).json", isDirectory: false)
    }

    /// Loads one feed, or throws `FeedStoreError.notFound`.
    public func load(id: String) throws -> Feed {
        try queue.sync {
            let url = fileURL(for: id)
            guard FileManager.default.fileExists(atPath: url.path) else {
                throw FeedStoreError.notFound(id: id)
            }
            let data = try Data(contentsOf: url)
            do {
                return try decoder.decode(Feed.self, from: data)
            } catch {
                throw FeedStoreError.corrupt(path: url.lastPathComponent)
            }
        }
    }

    /// Returns the cached feed, or `nil` when it is missing or unreadable.
    public func cached(id: String) -> Feed? {
        try? load(id: id)
    }

    public func save(_ feed: Feed) throws {
        try queue.sync {
            if index[feed.id] == nil, index.count >= limit {
                throw FeedStoreError.quotaExceeded(limit: limit)
            }
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true
            )
            let data = try encoder.encode(feed)
            try data.write(to: fileURL(for: feed.id), options: [.atomic])
            index[feed.id] = feed.updated
        }
    }

    public func remove(id: String) {
        queue.sync {
            index[id] = nil
            try? FileManager.default.removeItem(at: fileURL(for: id))
        }
    }

    /// Feeds whose last update is older than `age`, oldest first.
    public func stale(olderThan age: TimeInterval, now: Date = Date()) -> [String] {
        queue.sync {
            index
                .filter { now.timeIntervalSince($0.value) > age }
                .sorted { $0.value < $1.value }
                .map(\.key)
        }
    }
}

public struct Feed: Codable, Equatable, Sendable {
    public var id: String
    public var title: String
    public var updated: Date
    public var entries: [Entry]

    public init(id: String, title: String, updated: Date, entries: [Entry] = []) {
        self.id = id
        self.title = title
        self.updated = updated
        self.entries = entries
    }

    public struct Entry: Codable, Equatable, Sendable {
        public var link: URL
        public var headline: String
        public var published: Date?
    }

    /// Entries newest first; undated entries sort last.
    public var newestFirst: [Entry] {
        entries.sorted { lhs, rhs in
            switch (lhs.published, rhs.published) {
            case let (l?, r?): return l > r
            case (.some, .none): return true
            default: return false
            }
        }
    }
}
