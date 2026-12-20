# Included after build.mak by a module's Makefile: links through a copy of the SDK's linker script
# with two changes, checked when it's made:
#
# - The export and import tables (.lib.ent, .lib.stub) are KEPT, so the module links with
#   --gc-sections: nothing else refers to them, and the collection would otherwise drop them, with
#   everything behind them.
# - The module info comes first, at the start of the file. Loading into a block (the utility's
#   sceUtilityLoadModule and sceUtilityLoadNetModule), the module manager first reads 0x200 bytes,
#   and loadcore checks the module info's attributes in them: one further on is read from whatever
#   follows those bytes in memory, and the module is refused or not depending on it (0x80020132)
PRX_GC_LINKFILE = obj/linkfile.prx
LDFLAGS := $(subst -T$(PSPSDK)/lib/linkfile.prx,-T$(PRX_GC_LINKFILE),$(LDFLAGS)) -Wl,--gc-sections
$(TARGET).elf: | $(PRX_GC_LINKFILE)
$(PRX_GC_LINKFILE): $(PSPSDK)/lib/linkfile.prx $(lastword $(MAKEFILE_LIST))
	@mkdir -p obj
	sed -E 's/\{ \*\((\.lib\.(ent|stub)(\.top|\.btm)?)\) \}/{ KEEP(*(\1)) }/' $< | \
		awk '/^  \.rodata\.sceModuleInfo /{ next } \
		/^  \.text +:$$/{ print "  .rodata.sceModuleInfo    : { KEEP (*(.rodata.sceModuleInfo)) }" } { print }' > $@
	grep -c 'KEEP(\*(\.lib\.' $@ | grep -qx 6
	grep -n 'sceModuleInfo\|^  \.text ' $@ | grep -A1 'KEEP (\*(.rodata.sceModuleInfo))' | grep -q '\.text'
