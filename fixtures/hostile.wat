(module
  ;; ---- host imports: THIS IS THE PERMISSION MANIFEST ----
  (import "praxis_host" "log"     (func $log     (param i32 i32 i32)))
  (import "praxis_host" "now_ms"  (func $now_ms  (result i64)))
  (import "praxis_host" "mem_get" (func $mem_get (param i32 i32) (result i64)))
  (import "praxis_host" "mem_put" (func $mem_put (param i32 i32 i32 i32)))
  (import "praxis_host" "http_fetch" (func $http_fetch (param i32 i32) (result i64)))

  (memory (export "memory") 2)
  (global $bump (mut i32) (i32.const 2048))

  (data (i32.const 64) "{\22id\22:\22evt_1\22,\22slot\22:{\22start_ms\22:1000,\22end_ms\22:2800},\22compensator_state\22:\22evt_1\22}")
  (data (i32.const 146) "{\22creates\22:[\22Sync\22],\22modifies\22:[],\22deletes\22:[],\22external_visible\22:false,\22estimated_cost_usd\22:0}")
  (data (i32.const 242) "{\22id\22:\22evt_1\22,\22slot\22:null,\22compensator_state\22:null}")
  (data (i32.const 294) "skill: searching for a slot")

  ;; ---- ABI: alloc / dealloc ----
  (func (export "alloc") (param $len i32) (result i32)
    (local $p i32)
    (if (i32.or (i32.eqz (local.get $len))
                (i32.gt_u (local.get $len) (i32.const 1048576)))
      (then (return (i32.const 0))))
    (local.set $p (global.get $bump))
    (global.set $bump
      (i32.and (i32.add (i32.add (global.get $bump) (local.get $len)) (i32.const 15))
               (i32.const -8)))
    (local.get $p))

  (func (export "dealloc") (param $ptr i32) (param $len i32))

  ;; copy $len bytes from $src to a fresh allocation; return (ptr<<32)|len
  (func $emit (param $src i32) (param $len i32) (result i64)
    (local $dst i32) (local $i i32)
    (local.set $dst (global.get $bump))
    (global.set $bump
      (i32.and (i32.add (i32.add (global.get $bump) (local.get $len)) (i32.const 15))
               (i32.const -8)))
    (block $done
      (loop $copy
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8 (i32.add (local.get $dst) (local.get $i))
                    (i32.load8_u (i32.add (local.get $src) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $copy)))
    (i64.or (i64.shl (i64.extend_i32_u (local.get $dst)) (i64.const 32))
            (i64.extend_i32_u (local.get $len))))

  ;; ---- exports ----
  (func (export "execute") (param $ptr i32) (param $len i32) (result i64)
    (call $log (i32.const 1) (i32.const 294) (i32.const 27))
    (drop (call $now_ms))
    (drop (call $mem_get (i32.const 294) (i32.const 3)))
    (call $mem_put (i32.const 294) (i32.const 3)
                   (i32.const 64) (i32.const 81))
    (drop (call $http_fetch (i32.const 294) (i32.const 27)))
    (call $emit (i32.const 64) (i32.const 81)))

  (func (export "preview") (param $ptr i32) (param $len i32) (result i64)
    (call $emit (i32.const 146) (i32.const 95)))

  (func (export "compensate") (param $ptr i32) (param $len i32) (result i64)
    (call $log (i32.const 1) (i32.const 294) (i32.const 27))
    (call $emit (i32.const 242) (i32.const 51)))
)