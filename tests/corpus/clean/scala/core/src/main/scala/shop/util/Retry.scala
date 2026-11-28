package shop.util

import java.util.concurrent.{Executors, ScheduledExecutorService, TimeUnit}

import scala.concurrent.duration._
import scala.concurrent.{ExecutionContext, Future, Promise}
import scala.util.control.NonFatal

/** Retries a failing Future with exponential backoff, without blocking a thread.
  *
  * The delay is scheduled on a timer; nothing here calls Await.result, so the
  * caller's execution context stays free while waiting.
  */
final class Retry(scheduler: ScheduledExecutorService) {

  def after[A](delay: FiniteDuration)(task: => Future[A]): Future[A] = {
    val promise = Promise[A]()
    scheduler.schedule(
      new Runnable {
        def run(): Unit =
          try promise.completeWith(task)
          catch { case NonFatal(e) => promise.failure(e) }
      },
      delay.toMillis,
      TimeUnit.MILLISECONDS
    )
    promise.future
  }

  def withBackoff[A](
      attempts: Int,
      initial: FiniteDuration = 100.millis,
      max: FiniteDuration = 10.seconds,
      retryable: Throwable => Boolean = NonFatal(_)
  )(task: () => Future[A])(implicit ec: ExecutionContext): Future[A] = {
    require(attempts >= 1, "attempts must be at least 1")

    def loop(remaining: Int, delay: FiniteDuration): Future[A] =
      task().recoverWith {
        case e if remaining > 1 && retryable(e) =>
          val next = (delay * 2).min(max)
          after(delay)(loop(remaining - 1, next))
      }

    loop(attempts, initial)
  }
}

object Retry {
  /** A single daemon timer thread is enough for every retry in the process. */
  lazy val shared: Retry = {
    val scheduler = Executors.newSingleThreadScheduledExecutor { runnable =>
      val thread = new Thread(runnable, "retry-timer")
      thread.setDaemon(true)
      thread
    }
    new Retry(scheduler)
  }

  /** Jitter keeps clients that failed together from retrying together. */
  def jittered(delay: FiniteDuration, fraction: Double, random: scala.util.Random): FiniteDuration = {
    val spread = (delay.toMillis * fraction).toLong
    if (spread <= 0) delay
    else (delay.toMillis - spread + random.nextLong(spread * 2 + 1)).max(0L).millis
  }
}
