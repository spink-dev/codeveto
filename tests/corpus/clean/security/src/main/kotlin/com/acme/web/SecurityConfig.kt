package com.acme.web

import java.security.SecureRandom
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.web.SecurityFilterChain

@Configuration
class SecurityConfig(private val jdbc: JdbcTemplate) {
    private val random = SecureRandom()

    @Bean
    fun chain(http: HttpSecurity): SecurityFilterChain {
        http.authorizeHttpRequests { it.anyRequest().authenticated() }
        return http.build()
    }

    fun userName(id: Long): String? =
        jdbc.queryForObject("SELECT name FROM users WHERE id = ?", String::class.java, id)

    fun greeting(name: String): String = "Hello, $name"

    fun apiKey(): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun shuffleTiles(tiles: List<Int>): List<Int> = tiles.shuffled()
}
