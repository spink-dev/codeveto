package com.example.feed.cli

import com.example.feed.Article
import com.example.feed.FeedApi
import com.example.feed.FeedRepository
import com.example.feed.FeedState
import com.example.feed.TopicParser
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.system.exitProcess

private class FileFeedApi(private val dir: File) : FeedApi {
    override suspend fun topics(): List<String> =
        dir.listFiles { f -> f.extension == "feed" }.orEmpty().map { it.nameWithoutExtension }.sorted()

    override suspend fun articles(topicId: String): List<Article> {
        val file = File(dir, "$topicId.feed")
        val result = TopicParser.parse(file.readText())
        result.issues.forEach { System.err.println("$topicId: ${TopicParser.describe(it)}") }
        return result.articles
    }
}

fun main(args: Array<String>) = runBlocking {
    if (args.isEmpty()) {
        System.err.println("usage: feed <dir> [topic...]")
        exitProcess(2)
    }
    val dir = File(args[0])
    val followed = args.drop(1).toSet().ifEmpty { FileFeedApi(dir).topics().toSet() }
    val status = coroutineScope {
        val repo = FeedRepository(FileFeedApi(dir), this)
        repo.load(followed)
        when (val state = repo.feed.value) {
            is FeedState.Ready -> {
                state.articles.forEach { println("${it.publishedAt}  ${it.title}") }
                0
            }
            is FeedState.Failed -> {
                System.err.println("failed: ${state.reason}")
                1
            }
            FeedState.Loading -> 1
        }
    }
    if (status != 0) exitProcess(status)
}
