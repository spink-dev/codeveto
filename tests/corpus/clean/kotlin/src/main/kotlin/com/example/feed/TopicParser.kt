package com.example.feed

import java.time.Instant
import java.time.format.DateTimeParseException

/** Errors a feed document can contain; reported, never thrown with TODO(). */
sealed class ParseIssue(val line: Int) {
    class MissingField(line: Int, val field: String) : ParseIssue(line)
    class BadDate(line: Int, val raw: String) : ParseIssue(line)
}

data class ParseResult(val articles: List<Article>, val issues: List<ParseIssue>)

/**
 * Parses the line format `id|title|2024-05-01T10:00:00Z|topic1,topic2`.
 *
 * Lines starting with `#` are comments. A TODO marker in a title such as
 * "TODO(list) for Monday" is plain text.
 */
object TopicParser {
    private const val SEPARATOR = '|'

    fun parse(text: String): ParseResult {
        val articles = mutableListOf<Article>()
        val issues = mutableListOf<ParseIssue>()
        text.lineSequence().forEachIndexed { index, raw ->
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed
            when (val parsed = parseLine(index + 1, line)) {
                is Either.Left -> issues += parsed.value
                is Either.Right -> articles += parsed.value
            }
        }
        return ParseResult(articles, issues)
    }

    private fun parseLine(number: Int, line: String): Either<ParseIssue, Article> {
        val parts = line.split(SEPARATOR)
        val id = parts.getOrNull(0)?.takeIf { it.isNotBlank() }
            ?: return Either.Left(ParseIssue.MissingField(number, "id"))
        val title = parts.getOrNull(1)?.takeIf { it.isNotBlank() }
            ?: return Either.Left(ParseIssue.MissingField(number, "title"))
        val rawDate = parts.getOrNull(2) ?: return Either.Left(ParseIssue.MissingField(number, "date"))
        val date = try {
            Instant.parse(rawDate)
        } catch (e: DateTimeParseException) {
            return Either.Left(ParseIssue.BadDate(number, rawDate))
        }
        val topics = parts.getOrNull(3)
            ?.split(',')
            ?.map(String::trim)
            ?.filter(String::isNotEmpty)
            ?.toSet()
            .orEmpty()
        return Either.Right(Article(id, title, date, topics))
    }

    fun describe(issue: ParseIssue): String = when (issue) {
        is ParseIssue.MissingField -> "line ${issue.line}: missing ${issue.field}"
        is ParseIssue.BadDate -> "line ${issue.line}: bad date \"${issue.raw}\""
    }

    fun safeInt(raw: String?, fallback: Int): Int {
        if (raw == null) return fallback
        return try {
            raw.toInt()
        } catch (ignored: NumberFormatException) {
            fallback
        }
    }

    fun firstTopic(article: Article): String =
        requireNotNull(article.topicIds.firstOrNull()) { "article ${article.id} has no topic" }

    fun isUnread(seen: Set<String>?, id: String): Boolean = seen?.contains(id) != true
}

sealed interface Either<out L, out R> {
    data class Left<L>(val value: L) : Either<L, Nothing>
    data class Right<R>(val value: R) : Either<Nothing, R>
}
