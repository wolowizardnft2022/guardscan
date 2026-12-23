@echo off
setlocal
if not exist build mkdir build
pushd build
cmake .. -G "Ninja" -DCMAKE_BUILD_TYPE=Release || goto :error
cmake --build . || goto :error
popd
echo Build finished.
exit /b 0
:error
echo Build failed with %errorlevel%.
exit /b %errorlevel%
