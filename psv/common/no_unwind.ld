/* No unwind or C++ exception tables in vitals' modules (all but the app): they're C and never unwind
 * a stack. The compiler is told not to write them (-fno-unwind-tables); this drops what comes with
 * prebuilt libraries such as libgcc. Inserted before the code, so it's the first rule these
 * sections meet, ahead of the default script's own .ARM.exidx and .eh_frame */
SECTIONS
{
    /DISCARD/ : { *(.ARM.exidx .ARM.exidx.* .ARM.extab .ARM.extab.* .eh_frame .eh_frame_hdr .gcc_except_table .gcc_except_table.*) }
}
INSERT BEFORE .text;
