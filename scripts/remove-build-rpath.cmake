# The native mcpp build embeds its private LLVM search path even though our
# C++ runtime is static. Do not distribute paths on the build machine.
file(RPATH_REMOVE FILE "${PROGRAM}")
