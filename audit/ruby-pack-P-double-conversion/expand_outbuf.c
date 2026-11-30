#include "ruby.h"
#include <stddef.h>

/*
 * Minimal model of the CRuby Socket path:
 *   rsock_strbuf() -> rb_str_modify_expand()
 *   recvfrom(2) writes maxlen bytes
 *   rb_str_set_len() writes the encoding-sized terminator
 */
static VALUE
expand_and_fill(VALUE self, VALUE str, VALUE size_value)
{
    long size = NUM2LONG(size_value);
    long len = RSTRING_LEN(str);
    char *ptr;

    if (size < 0 || (size % 4) != 0) {
        rb_raise(rb_eArgError, "size must be a non-negative multiple of four");
    }

    if (len >= size) {
        rb_str_modify(str);
    }
    else {
        rb_str_modify_expand(str, size - len);
    }

    ptr = RSTRING_PTR(str);
    /* Fill valid UTF-32BE code points: U+0041 repeated. */
    for (long i = 0; i < size; i += 4) {
        ptr[i] = 0;
        ptr[i + 1] = 0;
        ptr[i + 2] = 0;
        ptr[i + 3] = 'A';
    }

    rb_str_set_len(str, size);
    return str;
}

void
Init_expand_outbuf(void)
{
    rb_define_global_function("expand_and_fill", expand_and_fill, 2);
}
