package shop.inventory

import scala.io.Source
import scala.util.{Try, Using}

/** Reads stock levels from a CSV export: `sku,on_hand,reserved` with a header row. */
object CsvImport {

  final case class Row(line: Int, sku: Sku, onHand: Int, reserved: Int)
  final case class Problem(line: Int, message: String)

  private val Header = Vector("sku", "on_hand", "reserved")

  def parseLine(line: Int, text: String): Either[Problem, Row] = {
    val cells = text.split(",", -1).map(_.trim).toVector
    if (cells.length != Header.length)
      Left(Problem(line, s"expected ${Header.length} columns, found ${cells.length}"))
    else
      for {
        sku      <- Sku.parse(cells(0)).left.map(Problem(line, _))
        onHand   <- count(line, "on_hand", cells(1))
        reserved <- count(line, "reserved", cells(2))
        _        <- Either.cond(reserved <= onHand, (), Problem(line, "reserved exceeds on_hand"))
      } yield Row(line, sku, onHand, reserved)
  }

  private def count(line: Int, column: String, cell: String): Either[Problem, Int] =
    cell.toIntOption match {
      case Some(n) if n >= 0 => Right(n)
      case Some(_)           => Left(Problem(line, s"$column must not be negative"))
      case None              => Left(Problem(line, s"$column is not a number: '$cell'"))
    }

  /** Parses every data row; rows with problems are reported, not dropped silently. */
  def parse(lines: Iterator[String]): (Vector[Row], Vector[Problem]) = {
    val numbered = lines.zipWithIndex.map { case (text, i) => (i + 1, text) }
    val header   = numbered.nextOption()
    val headerOk = header.exists { case (_, text) =>
      text.split(",").map(_.trim.toLowerCase).toVector == Header
    }
    if (!headerOk) (Vector.empty, Vector(Problem(1, "missing or unexpected header")))
    else {
      val results = numbered.filter { case (_, text) => text.trim.nonEmpty }.map {
        case (line, text) => parseLine(line, text)
      }.toVector
      (results.collect { case Right(row) => row }, results.collect { case Left(p) => p })
    }
  }

  def fromFile(path: String): Try[(Vector[Row], Vector[Problem])] =
    Using(Source.fromFile(path, "UTF-8"))(source => parse(source.getLines()))

  /** The last row per SKU wins, as in the export tool. */
  def latest(rows: Seq[Row]): Map[Sku, Row] =
    rows.groupMapReduce(_.sku)(identity)((a, b) => if (b.line > a.line) b else a)

  def summary(rows: Seq[Row], problems: Seq[Problem]): String = {
    val firstProblem = problems.headOption.map(p => s" (first: line ${p.line}, ${p.message})")
    s"${rows.size} rows imported, ${problems.size} rejected${firstProblem.getOrElse("")}"
  }

  /** A note for the operator; `.get` is never called on these options. */
  def describe(row: Option[Row]): String =
    row.fold("no row")(r => s"${r.sku.value}: ${r.onHand} on hand, ${r.reserved} reserved")
}
