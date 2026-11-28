import SwiftUI
import Reader

@MainActor
final class FeedListModel: ObservableObject {
    enum State: Equatable {
        case idle
        case loading
        case loaded([Feed])
        case failed(String)
    }

    @Published private(set) var state: State = .idle
    @Published var query = ""

    private let client: FeedClient
    private let store: FeedStore
    private let sources: [URL]

    init(client: FeedClient, store: FeedStore, sources: [URL]) {
        self.client = client
        self.store = store
        self.sources = sources
    }

    var visibleFeeds: [Feed] {
        guard case let .loaded(feeds) = state else { return [] }
        let needle = query.trimmingCharacters(in: .whitespaces)
        guard !needle.isEmpty else { return feeds }
        return feeds.filter { $0.title.localizedCaseInsensitiveContains(needle) }
    }

    func refresh() async {
        state = .loading
        let feeds = await client.fetchAll(sources)
        if feeds.isEmpty {
            let cached = sources.compactMap { store.cached(id: $0.absoluteString) }
            state = cached.isEmpty ? .failed("No feeds could be loaded.") : .loaded(cached)
            return
        }
        for feed in feeds {
            do {
                try store.save(feed)
            } catch FeedStoreError.quotaExceeded(let limit) {
                state = .failed("The cache is full (\(limit) feeds).")
                return
            } catch {
                // A failed cache write does not hide fresh results.
                continue
            }
        }
        state = .loaded(feeds)
    }
}

struct FeedListView: View {
    @StateObject var model: FeedListModel

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("Feeds")
                .searchable(text: $model.query)
                .refreshable { await model.refresh() }
                .task { await model.refresh() }
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.state {
        case .idle, .loading:
            ProgressView("Loading")
        case .failed(let message):
            ContentUnavailableView(
                "Nothing to read",
                systemImage: "exclamationmark.triangle",
                description: Text(message)
            )
        case .loaded:
            List(model.visibleFeeds, id: \.id) { feed in
                NavigationLink(value: feed.id) {
                    FeedRow(feed: feed)
                }
            }
            .navigationDestination(for: String.self) { id in
                EntryList(feedID: id, feeds: model.visibleFeeds)
            }
        }
    }
}

private struct FeedRow: View {
    let feed: Feed

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(feed.title).font(.headline)
            Text("\(feed.entries.count) entries, updated \(feed.updated, style: .relative) ago")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}

private struct EntryList: View {
    let feedID: String
    let feeds: [Feed]

    var body: some View {
        if let feed = feeds.first(where: { $0.id == feedID }) {
            List(feed.newestFirst, id: \.link) { entry in
                Link(entry.headline, destination: entry.link)
            }
            .navigationTitle(feed.title)
        } else {
            Text("This feed is no longer available.")
        }
    }
}
