#include "ruby.h"
#include <string.h>

/* Model rsock_strbuf -> native receive -> rb_str_set_len. */
static VALUE
expand_and_fill(VALUE self, VALUE str, VALUE size_value)
{
    long size = NUM2LONG(size_value);
    long len = RSTRING_LEN(str);

    if (size < 0) {
        rb_raise(rb_eArgError, "negative size");
    }

    if (len >= size) {
        rb_str_modify(str);
    }
    else {
        rb_str_modify_expand(str, size - len);
    }

    /* Simulate the native recvfrom(2) write into the prepared output buffer. */
    memset(RSTRING_PTR(str), 'D', (size_t)size);
    rb_str_set_len(str, size);
    return str;
}

void
Init_expand_outbuf(void)
{
    rb_define_global_function("expand_and_fill", expand_and_fill, 2);
}
