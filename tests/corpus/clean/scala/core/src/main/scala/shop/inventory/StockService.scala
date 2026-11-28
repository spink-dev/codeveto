package shop.inventory

import scala.concurrent.{ExecutionContext, Future}
import scala.util.control.NonFatal

/** A stock keeping unit: upper-case letters and digits, 3 to 32 characters. */
final case class Sku private (value: String) extends AnyVal

object Sku {
  private val Pattern = "^[A-Z0-9]{3,32}$".r

  def parse(raw: String): Either[String, Sku] = {
    val trimmed = raw.trim.toUpperCase
    if (Pattern.matches(trimmed)) Right(new Sku(trimmed))
    else Left(s"invalid sku: '$raw'")
  }
}

final case class StockLevel(sku: Sku, onHand: Int, reserved: Int) {
  def available: Int = math.max(0, onHand - reserved)
}

sealed trait StockError extends Product with Serializable
object StockError {
  final case class UnknownSku(sku: Sku)                       extends StockError
  final case class Insufficient(sku: Sku, wanted: Int, available: Int) extends StockError
  final case class Unavailable(reason: String)                extends StockError
}

trait StockRepository {
  def find(sku: Sku): Future[Option[StockLevel]]
  def reserve(sku: Sku, quantity: Int): Future[Unit]
}

/** Reservations against the stock repository, without blocking any thread. */
final class StockService(repo: StockRepository)(implicit ec: ExecutionContext) {

  def level(sku: Sku): Future[Either[StockError, StockLevel]] =
    repo
      .find(sku)
      .map(_.toRight(StockError.UnknownSku(sku)))
      .recover { case NonFatal(e) => Left(StockError.Unavailable(e.getMessage)) }

  def reserve(sku: Sku, quantity: Int): Future[Either[StockError, StockLevel]] =
    level(sku).flatMap {
      case Left(error) => Future.successful(Left(error))
      case Right(stock) if stock.available < quantity =>
        Future.successful(Left(StockError.Insufficient(sku, quantity, stock.available)))
      case Right(stock) =>
        repo
          .reserve(sku, quantity)
          .map(_ => Right(stock.copy(reserved = stock.reserved + quantity)))
    }

  /** Reserves every line or none: the first failure stops the batch. */
  def reserveAll(lines: Seq[(Sku, Int)]): Future[Either[StockError, Seq[StockLevel]]] =
    lines.foldLeft(Future.successful[Either[StockError, Vector[StockLevel]]](Right(Vector.empty))) {
      case (acc, (sku, quantity)) =>
        acc.flatMap {
          case Left(error) => Future.successful(Left(error))
          case Right(done) => reserve(sku, quantity).map(_.map(done :+ _))
        }
    }

  /** Levels for several SKUs; unknown ones are left out. */
  def levels(skus: Set[Sku]): Future[Map[Sku, StockLevel]] =
    Future
      .traverse(skus.toSeq)(sku => repo.find(sku).map(sku -> _))
      .map(_.collect { case (sku, Some(level)) => sku -> level }.toMap)

  def lowStock(skus: Set[Sku], threshold: Int): Future[Seq[Sku]] =
    levels(skus).map { found =>
      found.valuesIterator
        .filter(_.available <= threshold)
        .map(_.sku)
        .toSeq
        .sortBy(_.value)
    }
}
