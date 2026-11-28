package com.acme.web;

import java.io.IOException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.client.RestTemplate;

public class FlowController {
  private static final String RATES_API = "https://rates.example.com/v1/";
  private final ExpressionParser parser = new SpelExpressionParser();
  private final RestTemplate restTemplate = new RestTemplate();

  public void done(HttpServletRequest request, HttpServletResponse response) throws IOException {
    response.sendRedirect("/accounts/" + request.getParameter("id"));
  }

  public String rate(HttpServletRequest request) {
    return restTemplate.getForObject(RATES_API + "currencies/" + request.getParameter("c"), String.class);
  }

  public Object customerName(Object order) {
    return parser.parseExpression("customer.name").getValue(order);
  }

  public String afterSave(HttpServletRequest request) {
    return "redirect:/orders/" + request.getParameter("orderId");
  }
}
