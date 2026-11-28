package com.example.feed

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.IOException
import java.time.Instant

data class Article(
    val id: String,
    val title: String,
    val publishedAt: Instant,
    val topicIds: Set<String> = emptySet(),
    val imageUrl: String? = null,
)

sealed interface FeedState {
    data object Loading : FeedState
    data class Ready(val articles: List<Article>, val refreshedAt: Instant) : FeedState
    data class Failed(val reason: String) : FeedState
}

interface FeedApi {
    suspend fun topics(): List<String>
    suspend fun articles(topicId: String): List<Article>
}

/**
 * Loads the feed for followed topics in parallel. Coroutines run in the [scope] the caller
 * owns, never in GlobalScope, so leaving the screen cancels the refresh.
 */
class FeedRepository(
    private val api: FeedApi,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val now: () -> Instant = Instant::now,
) {
    private val state = MutableStateFlow<FeedState>(FeedState.Loading)
    private val refreshLock = Mutex()
    private var lastGood: FeedState.Ready? = null

    val feed: StateFlow<FeedState> = state.asStateFlow()

    val titles: Flow<List<String>> = state.map { s ->
        when (s) {
            is FeedState.Ready -> s.articles.map { it.title }
            FeedState.Loading, is FeedState.Failed -> emptyList()
        }
    }

    fun refresh(followed: Set<String>) {
        scope.launch { load(followed) }
    }

    suspend fun load(followed: Set<String>) = refreshLock.withLock {
        state.value = lastGood ?: FeedState.Loading
        val result = try {
            val articles = fetchAll(followed)
            FeedState.Ready(articles, now()).also { lastGood = it }
        } catch (e: IOException) {
            lastGood ?: FeedState.Failed(e.message ?: "network error")
        }
        state.value = result
    }

    private suspend fun fetchAll(followed: Set<String>): List<Article> = coroutineScope {
        val topics = withContext(io) { api.topics() }.filter { it in followed }
        topics
            .map { topic -> async(io) { api.articles(topic) } }
            .awaitAll()
            .flatten()
            .distinctBy { it.id }
            .sortedByDescending { it.publishedAt }
    }

    fun article(id: String): Article? {
        val ready = state.value as? FeedState.Ready ?: return null
        return ready.articles.firstOrNull { it.id == id }
    }

    fun headline(): String {
        val first = (state.value as? FeedState.Ready)?.articles?.firstOrNull()
        // A missing image is normal: use the placeholder instead of asserting with !!.
        val image = first?.imageUrl ?: PLACEHOLDER_IMAGE
        return first?.let { "${it.title} ($image)" } ?: "Nothing new"
    }

    companion object {
        const val PLACEHOLDER_IMAGE = "res://placeholder"
    }
}
