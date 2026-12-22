# Included after build.mak by every module's Makefile: header tracking. The compiler writes each
# object's .d next to it (-MMD), listing the headers it was compiled from, which make then reads: a
# header changed since rebuilds every object that includes it. -MP adds an empty rule for each
# header, so one deleted or renamed doesn't stop the build. Without it, an object built before a
# header changed was kept as it was, and could disagree with the rest about a struct's size.
# build.mak has already set CFLAGS and ASFLAGS (with :=), so these add to them.
CFLAGS += -MMD -MP
ASFLAGS += -MMD -MP
EXTRA_CLEAN += $(OBJS:.o=.d)
-include $(wildcard $(OBJS:.o=.d))
