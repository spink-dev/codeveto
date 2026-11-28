package shop.pricing

import java.util.concurrent.atomic.AtomicReference

import scala.math.BigDecimal.RoundingMode

/** Prices in minor units (cents) to keep arithmetic exact. Scala 3 syntax. */
opaque type Money = Long

object Money:
  def cents(value: Long): Money = value
  def parse(text: String): Option[Money] =
    text.trim match
      case s"$whole.$fraction" if fraction.length == 2 =>
        for
          w <- whole.toLongOption
          f <- fraction.toLongOption
        yield w * 100 + f
      case whole => whole.toLongOption.map(_ * 100)

  extension (m: Money)
    def +(other: Money): Money = m + other
    def times(quantity: Int): Money = m * quantity
    def percent(p: BigDecimal): Money =
      (BigDecimal(m) * p / 100).setScale(0, RoundingMode.HALF_EVEN).toLong
    def show: String = f"${m / 100}%d.${math.abs(m % 100)}%02d"

enum Discount:
  case None
  case Percent(value: BigDecimal)
  case Fixed(amount: Money)

  def applyTo(price: Money): Money = this match
    case Discount.None           => price
    case Discount.Percent(value) => Money.cents(price - price.percent(value))
    case Discount.Fixed(amount)  => Money.cents(math.max(0L, price - amount))

final case class Line(sku: String, unit: Money, quantity: Int, discount: Discount = Discount.None):
  def total: Money = discount.applyTo(unit.times(quantity))

/** The current price list, swapped atomically when a new one is published. */
final class PriceList(initial: Map[String, Money]):
  private val currentRef = AtomicReference(initial)

  def price(sku: String): Option[Money] = currentRef.get.get(sku)

  def publish(next: Map[String, Money]): Unit = currentRef.set(next)

  def quote(lines: Seq[(String, Int)]): Either[String, Seq[Line]] =
    lines.foldLeft[Either[String, Vector[Line]]](Right(Vector.empty)) {
      case (Left(error), _) => Left(error)
      case (Right(done), (sku, quantity)) =>
        price(sku) match
          case Some(unit) => Right(done :+ Line(sku, unit, quantity))
          case scala.None => Left(s"no price for $sku")
    }

object Totals:
  def subtotal(lines: Seq[Line]): Money = lines.map(_.total).foldLeft(Money.cents(0))(_ + _)

  def withTax(lines: Seq[Line], ratePercent: BigDecimal): Money =
    val net = subtotal(lines)
    net + net.percent(ratePercent)

  def receipt(lines: Seq[Line]): String =
    val body = lines.map(l => s"${l.sku} x${l.quantity}  ${l.total.show}")
    (body :+ s"total  ${subtotal(lines).show}").mkString("\n")
