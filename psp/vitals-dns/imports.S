# vitals-boot's DNS system calls (../vitals-boot/exports.exp)
	.set noreorder

#include "pspimport.s"

	IMPORT_START "VitalsDns",0x40090000
	IMPORT_FUNC "VitalsDns",0x8E7E7C08,vitalsDnsQuery
	IMPORT_FUNC "VitalsDns",0x8FE1C3C7,vitalsDnsAnswer
