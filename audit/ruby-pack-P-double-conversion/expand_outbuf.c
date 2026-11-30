#include "ruby.h"
#include <string.h>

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

    if (size < 0) {
        rb_raise(rb_eArgError, "size must be non-negative");
    }

    if (len >= size) {
        rb_str_modify(str);
    }
    else {
        rb_str_modify_expand(str, size - len);
    }

    /* Model a full-length recvfrom(2) write. */
    memset(RSTRING_PTR(str), 'A', (size_t)size);
    rb_str_set_len(str, size);
    return str;
}

void
Init_expand_outbuf(void)
{
    rb_define_global_function("expand_and_fill", expand_and_fill, 2);
}
