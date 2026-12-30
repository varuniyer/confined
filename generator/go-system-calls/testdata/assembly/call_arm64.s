#include "textflag.h"

TEXT ·call(SB), NOSPLIT, $0-0
	B	·named(SB)

TEXT ·callArgument(SB), NOSPLIT, $0-8
	MOVD	function+0(FP), R26
	MOVD	(R26), R0
	B	(R0)
