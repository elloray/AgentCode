" Use actual read/write events, not direct calls to the test harness.
L1Open src/sample.c
call assert_equal('int main() { return nope; }',getline(1))
L1Check
call assert_equal(1,len(getloclist(0)))
try
  L1Test
  cquit 71
catch /^L1 refused$/
endtry
call setline(1,'int main() { return 0; }')
L1Check
call assert_equal(0,len(getloclist(0)))
write
try
  L1Stop
  cquit 72
catch /^L1 refused$/
endtry
L1Test
L1Stop
if len(v:errors) | cquit 73 | endif
qall!
