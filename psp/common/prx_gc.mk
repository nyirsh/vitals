# Included after build.mak by a module's Makefile: links with --gc-sections, through the SDK's
# linker script made to KEEP the export and import tables (.lib.ent, .lib.stub), which nothing else
# refers to and the collection would otherwise drop, with everything behind them
PRX_GC_LINKFILE = obj/linkfile.prx
LDFLAGS := $(subst -T$(PSPSDK)/lib/linkfile.prx,-T$(PRX_GC_LINKFILE),$(LDFLAGS)) -Wl,--gc-sections
$(TARGET).elf: | $(PRX_GC_LINKFILE)
$(PRX_GC_LINKFILE): $(PSPSDK)/lib/linkfile.prx
	@mkdir -p obj
	sed -E 's/\{ \*\((\.lib\.(ent|stub)(\.top|\.btm)?)\) \}/{ KEEP(*(\1)) }/' $< > $@
	grep -c 'KEEP(\*(\.lib\.' $@ | grep -qx 6
