(module
  (type $unary (func (param i32) (result i32)))
  (type $nullary (func (result i32)))
  (import "env" "add" (func $add (type $unary)))
  (memory 1)
  (global $seed i32 (i32.const 7))
  (func $square (type $unary) (param i32) (result i32)
    local.get 0
    local.get 0
    i32.mul)
  (func $main (export "main") (type $nullary) (result i32)
    i32.const 9
    call $square
    drop
    i32.const 1
    call $add))