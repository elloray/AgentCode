" Read the source and the vacant destination before moving any bytes.
L1Open src/notes.txt
call assert_equal('reviewed note',getline(1))
L1Open archive/notes.txt
call assert_true(b:l1_absent)
try
  L1Request {"op":"rename","key":"src/notes.txt","version":0,"to":"archive/notes.txt","targetVersion":7}
  cquit 91
catch /^L1 refused$/
endtry
L1Request {"op":"rename","key":"src/notes.txt","version":0,"to":"archive/notes.txt","targetVersion":0}
edit!
call assert_equal(1,b:l1_version)
call assert_equal('reviewed note',getline(1))
L1Open src/notes.txt
edit!
call assert_true(b:l1_absent)
call assert_equal(1,b:l1_version)
L1Test
L1Stop
if len(v:errors) | cquit 92 | endif
qall!
