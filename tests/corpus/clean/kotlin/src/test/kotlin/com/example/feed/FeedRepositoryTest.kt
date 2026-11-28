package com.example.feed

import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import java.io.IOException
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class FeedRepositoryTest {
    private val t0 = Instant.parse("2024-05-01T10:00:00Z")

    private class FakeApi(var failing: Boolean = false) : FeedApi {
        override suspend fun topics() = listOf("kotlin", "android")
        override suspend fun articles(topicId: String): List<Article> {
            if (failing) throw IOException("offline")
            return listOf(Article("$topicId-1", "About $topicId", Instant.EPOCH, setOf(topicId)))
        }
    }

    @Test
    fun loadsFollowedTopicsOnly() = runBlocking {
        val dispatcher = StandardTestDispatcher()
        val repo = FeedRepository(FakeApi(), TestScope(dispatcher), dispatcher) { t0 }
        repo.load(setOf("kotlin"))
        val state = assertIs<FeedState.Ready>(repo.feed.value)
        assertEquals(listOf("kotlin-1"), state.articles.map { it.id })
        assertEquals("About kotlin", repo.article("kotlin-1")!!.title)
    }

    @Test
    fun keepsLastGoodFeedWhenOffline() = runBlocking {
        val api = FakeApi()
        val dispatcher = StandardTestDispatcher()
        val repo = FeedRepository(api, TestScope(dispatcher), dispatcher) { t0 }
        repo.load(setOf("android"))
        api.failing = true
        repo.load(setOf("android"))
        assertIs<FeedState.Ready>(repo.feed.value)
    }

    private fun unused(): Nothing = TODO("not needed by these tests")
}
