package controllers

import javax.inject.Inject

import scala.concurrent.{ExecutionContext, Future}

import play.api.libs.json.{Json, OWrites}
import play.api.mvc.{AbstractController, Action, AnyContent, ControllerComponents}
import shop.inventory.{Sku, StockError, StockLevel, StockService}

/** JSON endpoints for stock levels. Every action is asynchronous. */
class StockController @Inject() (stock: StockService, cc: ControllerComponents)(implicit
    ec: ExecutionContext
) extends AbstractController(cc) {

  private implicit val levelWrites: OWrites[StockLevel] = OWrites { level =>
    Json.obj(
      "sku"       -> level.sku.value,
      "onHand"    -> level.onHand,
      "reserved"  -> level.reserved,
      "available" -> level.available
    )
  }

  private def problem(error: StockError) = error match {
    case StockError.UnknownSku(sku) =>
      NotFound(Json.obj("error" -> s"unknown sku ${sku.value}"))
    case StockError.Insufficient(sku, wanted, available) =>
      Conflict(
        Json.obj("error" -> "insufficient stock", "sku" -> sku.value, "wanted" -> wanted, "available" -> available)
      )
    case StockError.Unavailable(_) =>
      ServiceUnavailable(Json.obj("error" -> "stock service unavailable"))
  }

  def show(raw: String): Action[AnyContent] = Action.async {
    Sku.parse(raw) match {
      case Left(message) => Future.successful(BadRequest(Json.obj("error" -> message)))
      case Right(sku) =>
        stock.level(sku).map {
          case Right(level) => Ok(Json.toJson(level))
          case Left(error)  => problem(error)
        }
    }
  }

  def reserve(raw: String): Action[AnyContent] = Action.async { request =>
    val quantity = request.getQueryString("quantity").flatMap(_.toIntOption).filter(_ > 0)
    (Sku.parse(raw), quantity) match {
      case (Left(message), _) => Future.successful(BadRequest(Json.obj("error" -> message)))
      case (_, None) =>
        Future.successful(BadRequest(Json.obj("error" -> "quantity must be a positive number")))
      case (Right(sku), Some(n)) =>
        stock.reserve(sku, n).map {
          case Right(level) => Ok(Json.toJson(level))
          case Left(error)  => problem(error)
        }
    }
  }

  def low(threshold: Int): Action[AnyContent] = Action.async { request =>
    val skus = request
      .getQueryString("skus")
      .toSeq
      .flatMap(_.split(","))
      .map(Sku.parse)
      .collect { case Right(sku) => sku }
      .toSet
    if (skus.isEmpty) Future.successful(BadRequest(Json.obj("error" -> "no valid skus")))
    else stock.lowStock(skus, threshold).map(found => Ok(Json.toJson(found.map(_.value))))
  }

  def health: Action[AnyContent] = Action {
    val version = sys.props.get("app.version").getOrElse("dev")
    Ok(Json.obj("status" -> "ok", "version" -> version))
  }
}
