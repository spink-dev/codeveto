import 'dart:io';

import 'package:shop/price_formatter.dart';
import 'package:test/test.dart';

void main() {
  group('PriceFormatter', () {
    late PriceFormatter formatter;

    setUp(() => formatter = PriceFormatter(locale: 'de_CH'));

    test('formats francs', () {
      expect(formatter.format(1234), "CHF 12.34");
    });

    test('rounds half to even', () {
      expect(formatter.format(1235, decimals: 1), "CHF 12.4");
    }, skip: Platform.isWindows ? 'ICU data differs on Windows' : null);

    test('lets the event loop run', () async {
      final future = formatter.formatLater(100);
      await Future<void>.delayed(Duration.zero);
      expect(await future, "CHF 1.00");
    });
  }, solo: false);
}
