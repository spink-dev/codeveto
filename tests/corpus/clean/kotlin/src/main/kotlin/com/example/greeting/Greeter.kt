package com.example.greeting

import java.time.LocalTime

enum class Tone { FORMAL, CASUAL }

data class Person(val name: String, val title: String? = null)

class Greeter(private val clock: () -> LocalTime = LocalTime::now) {
    fun greet(person: Person, tone: Tone = Tone.CASUAL): String {
        val period = when (clock().hour) {
            in 5..11 -> "morning"
            in 12..17 -> "afternoon"
            else -> "evening"
        }
        val name = when (tone) {
            Tone.FORMAL -> listOfNotNull(person.title, person.name).joinToString(" ")
            Tone.CASUAL -> person.name.substringBefore(' ')
        }
        return "Good $period, $name!"
    }

    fun greetAll(people: List<Person>): List<String> =
        people.sortedBy { it.name.lowercase() }.map { greet(it) }
}

fun main() {
    val greeter = Greeter { LocalTime.of(9, 30) }
    println(greeter.greet(Person("Ada Lovelace", "Countess"), Tone.FORMAL))
}
