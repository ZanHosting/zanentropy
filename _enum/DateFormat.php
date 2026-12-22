<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * How the digits of a date read. The digit-only formats are written
 * without separators; the formats with separators take a slash, a dash,
 * a dot or an underscore. The value is the name of the format in the measured
 * prices.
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
    /** Month, day and year with separators between, such as 11/23/1982. */
    case MONTH_DAY_YEAR_SEPARATED = 'mdy';
    /** Day, month and year with separators between, such as 23.11.1982. */
    case DAY_MONTH_YEAR_SEPARATED = 'dmy';
    /** Year, month and day with separators between, such as 1982-11-23. */
    case YEAR_MONTH_DAY_SEPARATED = 'ymd';
    /** Year, day and month with separators between, such as 1977/16/06. */
    case YEAR_DAY_MONTH_SEPARATED = 'ydm';
    /** Year, day and month in digits, such as 19771606. */
    case YEAR_DAY_MONTH = 'yyyyddmm';
    /** Month and a year of two digits, such as 0682. */
    case MONTH_TWO_DIGIT_YEAR = 'mmyy';
    /** Month and year, such as 061982. */
    case MONTH_YEAR = 'mmyyyy';
    /** Month and year with a separator between, such as 06/1982 or 06-82. */
    case MONTH_YEAR_SEPARATED = 'my';
}
