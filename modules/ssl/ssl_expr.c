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
 *  _ __ ___   ___   __| |    ___ ___| |  mod_ssl
 * | '_ ` _ \ / _ \ / _` |   / __/ __| |  Apache Interface to OpenSSL
 * | | | | | | (_) | (_| |   \__ \__ \ |
 * |_| |_| |_|\___/ \__,_|___|___/___/_|
 *                      |_____|
 *  ssl_expr.c
 *  Expression Handling
 */
                             /* ``It is hard to fly with
                                  the eagles when you work
                                  with the turkeys.''
                                          -- Unknown  */
#include "ssl_private.h"

/*  _________________________________________________________________
**
**  Expression Handling
**  _________________________________________________________________
*/

ssl_expr *ssl_expr_comp(apr_pool_t *pool, const char *input,
                        const char **error)
{
    ssl_expr_info_type info = { pool, input, NULL, NULL };
    void *scanner;
    int rc;

    if (ssl_expr_yylex_init_extra(&info, &scanner) != 0) {
        *error = "Cannot initialize expression scanner";
        return NULL;
    }
    rc = ssl_expr_yyparse(&info, scanner);
    ssl_expr_yylex_destroy(scanner);

    if (rc != 0 || info.error || !info.expr) {
        *error = info.error ? info.error : "Cannot parse expression";
        return NULL;
    }
    if (info.expr->boolean_depth > 128) {
        *error = "SSL expression is nested too deeply";
        return NULL;
    }
    *error = NULL;
    return info.expr;
}

ssl_expr *ssl_expr_make(apr_pool_t *pool, ssl_expr_node_op op, void *a1,
                        void *a2)
{
    ssl_expr *node;

    node = (ssl_expr *)apr_palloc(pool, sizeof(ssl_expr));
    node->node_op   = op;
    node->node_arg1 = (char *)a1;
    node->node_arg2 = (char *)a2;
    /* Only these operators introduce another recursive boolean evaluation.
     * Flat membership lists are walked iteratively. */
    node->boolean_depth = 1;
    if (op == op_Not) {
        node->boolean_depth += ((ssl_expr *)a1)->boolean_depth;
    }
    else if (op == op_And || op == op_Or) {
        unsigned int left = ((ssl_expr *)a1)->boolean_depth;
        unsigned int right = ((ssl_expr *)a2)->boolean_depth;
        node->boolean_depth += left > right ? left : right;
    }
    return node;
}

int ssl_expr_exec(request_rec *r, ssl_expr *expr, const char **error)
{
    BOOL rc;

    *error = NULL;
    rc = ssl_expr_eval(r, expr, error);
    return *error ? -1 : (rc ? 1 : 0);
}

int ssl_expr_has_file_func(ssl_expr *node)
{
    if (!node) {
        return 0;
    }
    switch (node->node_op) {
        case op_Not:
        case op_Comp:
            return ssl_expr_has_file_func((ssl_expr *)node->node_arg1);
        case op_Or:
        case op_And:
        case op_EQ:
        case op_NE:
        case op_LT:
        case op_LE:
        case op_GT:
        case op_GE:
            return ssl_expr_has_file_func((ssl_expr *)node->node_arg1)
                || ssl_expr_has_file_func((ssl_expr *)node->node_arg2);
        case op_IN: {
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            if (ssl_expr_has_file_func((ssl_expr *)node->node_arg1)) {
                return 1;
            }
            while (e2 != NULL) {
                if (ssl_expr_has_file_func((ssl_expr *)e2->node_arg1)) {
                    return 1;
                }
                e2 = (ssl_expr *)e2->node_arg2;
            }
            return 0;
        }
        case op_REG:
        case op_NRE:
            return ssl_expr_has_file_func((ssl_expr *)node->node_arg1);
        case op_Func: {
            char *name = (char *)node->node_arg1;
            return (name != NULL && strEQ(name, "file"));
        }
        default:
            return 0;
    }
}
