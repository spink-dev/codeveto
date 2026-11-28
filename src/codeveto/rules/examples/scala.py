"""Examples for the scala pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "scala/await-result": [
        bad(
            "app/controllers/OrderController.scala",
            "package controllers\n"
            "\n"
            "import scala.concurrent.Await\n"
            "import scala.concurrent.duration._\n"
            "\n"
            "class OrderController(orders: OrderService, cc: ControllerComponents)\n"
            "    extends AbstractController(cc) {\n"
            "  def show(id: Long) = Action {\n"
            "    val order = Await.result(orders.find(id), 5.seconds)  // expect\n"
            "    Ok(views.html.order(order))\n"
            "  }\n"
            "}\n",
            note="Each request parks a server thread until the lookup finishes.",
        ),
        bad(
            "core/src/main/scala/shop/Prices.scala",
            "package shop\n"
            "\n"
            "object Prices {\n"
            "  def total(ids: Seq[Long])(implicit ec: ExecutionContext): BigDecimal =\n"
            "    scala.concurrent.Await.result(Future.traverse(ids)(lookup), Duration.Inf).sum  // expect\n"
            "}\n",
            note="Duration.Inf: a lost reply blocks forever.",
        ),
        good(
            "app/controllers/OrderController.scala",
            "package controllers\n"
            "\n"
            "class OrderController(orders: OrderService, cc: ControllerComponents)(implicit\n"
            "    ec: ExecutionContext\n"
            ") extends AbstractController(cc) {\n"
            "  // No Await.result here: the action stays asynchronous.\n"
            "  def show(id: Long) = Action.async {\n"
            "    orders.find(id).map(order => Ok(views.html.order(order)))\n"
            "  }\n"
            "}\n",
        ),
        good(
            "core/src/test/scala/shop/PricesSpec.scala",
            "package shop\n"
            "\n"
            "class PricesSpec extends AnyFlatSpec {\n"
            '  "total" should "add prices" in {\n'
            "    Await.result(Prices.total(Seq(1L, 2L)), 1.second) shouldBe BigDecimal(3)\n"
            "  }\n"
            "}\n",
            note="Test code is not reported.",
        ),
    ],
    "scala/option-get": [
        bad(
            "core/src/main/scala/shop/Checkout.scala",
            "package shop\n"
            "\n"
            "final class Checkout(users: UserRepository) {\n"
            "  def email(id: UserId): String =\n"
            "    users.find(id).get.email  // expect\n"
            "}\n",
            note="A missing user throws NoSuchElementException.",
        ),
        bad(
            "core/src/main/scala/shop/Config.scala",
            "package shop\n"
            "\n"
            "object Config {\n"
            '  val port: Int = sys.env.get("PORT").map(_.toInt).get  // expect\n'
            "}\n",
        ),
        good(
            "core/src/main/scala/shop/Checkout.scala",
            "package shop\n"
            "\n"
            "final class Checkout(users: UserRepository, settings: Configuration) {\n"
            "  def email(id: UserId): Option[String] = users.find(id).map(_.email)\n"
            "\n"
            "  def port: Int =\n"
            '    sys.env.get("PORT").flatMap(_.toIntOption).getOrElse(9000)\n'
            "\n"
            '  def name: String = settings.get[String]("app.name")\n'
            "}\n",
            note="Map lookups with arguments, getOrElse and typed configuration reads.",
        ),
        good(
            "core/src/main/scala/shop/Notes.scala",
            "package shop\n"
            "\n"
            "object Notes {\n"
            '  val hint = "never call opt.get in handlers"\n'
            "  // users.find(id).get would throw\n"
            "}\n",
            note="A string and a comment only mention .get.",
        ),
    ],
}
