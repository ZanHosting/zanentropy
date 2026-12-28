<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Date formats recognized during strength measurement. Digit-only formats
 * have no separator; separated formats accept `/`, `-`, `.`, or `_`. Enum
 * values match the keys used in the measured price table.
 *
 * @internal
 */
enum DateFormat: string
{
    case MONTH_DAY = 'mmdd';
    case DAY_MONTH = 'ddmm';
    case MONTH_DAY_TWO_DIGIT_YEAR = 'mmddyy';
    case DAY_MONTH_TWO_DIGIT_YEAR = 'ddmmyy';
    case TWO_DIGIT_YEAR_MONTH_DAY = 'yymmdd';
    case MONTH_DAY_YEAR = 'mmddyyyy';
    case DAY_MONTH_YEAR = 'ddmmyyyy';
    case YEAR_MONTH_DAY = 'yyyymmdd';
    /** Month, day, and year with separators (e.g. `11/23/1982`). */
    case MONTH_DAY_YEAR_SEPARATED = 'mdy';
    /** Day, month, and year with separators (e.g. `23.11.1982`). */
    case DAY_MONTH_YEAR_SEPARATED = 'dmy';
    /** Year, month, and day with separators (e.g. `1982-11-23`). */
    case YEAR_MONTH_DAY_SEPARATED = 'ymd';
    /** Year, day, and month with separators (e.g. `1977/16/06`). */
    case YEAR_DAY_MONTH_SEPARATED = 'ydm';
    /** Year, day, and month as digits only (e.g. `19771606`). */
    case YEAR_DAY_MONTH = 'yyyyddmm';
    /** Two-digit month and two-digit year (e.g. `0682`). */
    case MONTH_TWO_DIGIT_YEAR = 'mmyy';
    /** Two-digit month and four-digit year (e.g. `061982`). */
    case MONTH_YEAR = 'mmyyyy';
    /** Month and year with a separator (e.g. `06/1982` or `06-82`). */
    case MONTH_YEAR_SEPARATED = 'my';
}
