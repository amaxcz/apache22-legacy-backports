/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*                      _             _
 *  _ __ ___   ___   __| |    ___ ___| |
 * | '_ ` _ \ / _ \ / _` |   / __/ __| |
 * | | | | | | (_) | (_| |   \__ \__ \ | mod_ssl - Apache Interface to OpenSSL
 * |_| |_| |_|\___/ \__,_|___|___/___/_| http://www.modssl.org/
 *                      |_____|
 *  ssl_expr_scan.l
 *  Expression Scanner
 */
                             /* ``Killing for peace is
                                  like fucking for virginity.''
                                             -- Unknown  */

/*  _________________________________________________________________
**
**  Expression Scanner
**  _________________________________________________________________
*/

%{
#include "ssl_private.h"

#include "ssl_expr_parse.h"

#define YY_DECL int ssl_expr_yylex(YYSTYPE *value, void *yyscanner)
#define YY_INPUT(buf, result, max_size)                                        \
    do {                                                                     \
        result = 0;                                                          \
        while (result < (max_size) && *yyextra->input) {                      \
            (buf)[result++] = *yyextra->input++;                              \
        }                                                                    \
    } while (0)

#define MAX_STR_LEN 2048

#define LEX_ERROR(message)                                                   \
    do {                                                                     \
        yyextra->error = (message);                                          \
        return 0;                                                            \
    } while (0)

#define APPEND_LITERAL(buffer, cursor, text, count)                           \
    do {                                                                     \
        apr_size_t append_len = (count);                                     \
        if (append_len > sizeof(buffer) - 1 - ((cursor) - (buffer))) {        \
            LEX_ERROR("Literal exceeds maximum length");                     \
        }                                                                    \
        memcpy((cursor), (text), append_len);                                \
        (cursor) += append_len;                                              \
    } while (0)
%}

%pointer
/* %option stack */
%option never-interactive reentrant noinput nounput
%option extra-type="ssl_expr_info_type *"
%option noyywrap
%x str
%x regex regex_flags

%%

  char  caStr[MAX_STR_LEN];
  char *cpStr = NULL;
  char  caRegex[MAX_STR_LEN];
  char *cpRegex = NULL;
  char  cRegexDel = NUL;

 /*
  * Whitespaces
  */
[ \t\n]+ {
    /* NOP */
}

 /*
  * C-style strings ("...")
  */
\" {
    cpStr = caStr;
    BEGIN(str);
}
<str>\" {
    BEGIN(INITIAL);
    *cpStr = NUL;
    value->cpVal = apr_pstrdup(yyextra->pool, caStr);
    return T_STRING;
}
<str>\n {
    LEX_ERROR("Unterminated string");
}
<str>\\[0-7]{1,3} {
    unsigned int octal;
    char byte;

    if (sscanf(yytext + 1, "%o", &octal) != 1 || octal == 0 || octal > 0xff) {
        LEX_ERROR("Invalid octal escape sequence");
    }
    byte = (char)octal;
    APPEND_LITERAL(caStr, cpStr, &byte, 1);
}
<str>\\[0-9]+ {
    LEX_ERROR("Bad escape sequence");
}
<str>\\(.|\n) {
    char byte = yytext[1];

    switch (byte) {
    case 'n': byte = '\n'; break;
    case 'r': byte = '\r'; break;
    case 't': byte = '\t'; break;
    case 'b': byte = '\b'; break;
    case 'f': byte = '\f'; break;
    }
    APPEND_LITERAL(caStr, cpStr, &byte, 1);
}
<str>[^\\\n\"]+ {
    APPEND_LITERAL(caStr, cpStr, yytext, yyleng);
}
<str>\\ {
    LEX_ERROR("Incomplete escape sequence");
}
<str><<EOF>> {
    LEX_ERROR("Unterminated string");
}

 /*
  * Regular Expression
  */
"m". {
    cRegexDel = yytext[1];
    cpRegex = caRegex;
    BEGIN(regex);
}
<regex>.|\n {
    if (yytext[0] == cRegexDel) {
        *cpRegex = NUL;
        BEGIN(regex_flags);
    }
    else {
        APPEND_LITERAL(caRegex, cpRegex, yytext, 1);
    }
}
<regex><<EOF>> {
    LEX_ERROR("Unterminated regular expression");
}
<regex_flags>i {
    value->cpVal = apr_pstrdup(yyextra->pool, caRegex);
    BEGIN(INITIAL);
    return T_REGEX_I;
}
<regex_flags>.|\n {
    value->cpVal = apr_pstrdup(yyextra->pool, caRegex);
    yyless(0);
    BEGIN(INITIAL);
    return T_REGEX;
}
<regex_flags><<EOF>> {
    value->cpVal = apr_pstrdup(yyextra->pool, caRegex);
    BEGIN(INITIAL);
    return T_REGEX;
}

 /*
  * Operators
  */
"eq"  { return T_OP_EQ; }
"=="  { return T_OP_EQ; }
"ne"  { return T_OP_NE; }
"!="  { return T_OP_NE; }
"lt"  { return T_OP_LT; }
"<"   { return T_OP_LT; }
"le"  { return T_OP_LE; }
"<="  { return T_OP_LE; }
"gt"  { return T_OP_GT; }
">"   { return T_OP_GT; }
"ge"  { return T_OP_GE; }
">="  { return T_OP_GE; }
"=~"  { return T_OP_REG; }
"!~"  { return T_OP_NRE; }
"and" { return T_OP_AND; }
"&&"  { return T_OP_AND; }
"or"  { return T_OP_OR; }
"||"  { return T_OP_OR; }
"not" { return T_OP_NOT; }
"!"   { return T_OP_NOT; }
"in"  { return T_OP_IN; }
[Oo][Ii][Dd] { return T_OP_OID; }

 /*
  * Functions
  */
"file" { return T_FUNC_FILE; }

 /*
  * Specials
  */
"true"  { return T_TRUE; }
"false" { return T_FALSE; }

 /*
  * Digits
  */
[0-9]+ {
    value->cpVal = apr_pstrdup(yyextra->pool, yytext);
    return T_DIGIT;
}

 /*
  * Identifiers
  */
[a-zA-Z][a-zA-Z0-9_:-]* {
    value->cpVal = apr_pstrdup(yyextra->pool, yytext);
    return T_ID;
}

 /*
  * Anything else is returned as is...
  */
.|\n {
    return yytext[0];
}

%%
