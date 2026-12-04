// SPDX-FileCopyrightText: 2025 Ledger https://www.ledger.com - INSTITUT MINES TELECOM
//
// SPDX-License-Identifier: Apache-2.0

use parser::parser::{Inst, Opcode, Var, Varnode};
use z3::{Config, Context};
use zorya::concolic::ConcolicExecutor;

#[cfg(test)]
mod tests {
    use parser::parser::Size;
    use z3::ast::Float;
    use zorya::concolic::executor_float::{
        handle_float_equal, handle_float_less, handle_float_nan,
    };
    use zorya::concolic::{ConcolicVar, ConcreteVar, Logger, SymbolicVar};

    use super::*;

    fn setup_executor() -> ConcolicExecutor<'static> {
        let cfg = Config::new();
        let ctx = Box::leak(Box::new(Context::new(&cfg)));
        let logger = Logger::new("execution_log.txt", false).expect("Failed to create logger");
        let trace_logger =
            Logger::new("trace_log.txt", true).expect("Failed to create trace logger");
        let mut executor = ConcolicExecutor::new_for_tests(ctx, logger, trace_logger)
            .expect("Failed to create executor");

        for (start_addr, size) in [(0x10000u64, 0x1000usize), (0x20000, 0x1000)] {
            if executor
                .state
                .memory
                .mmap(start_addr, size, 0x3, 0x20, -1, 0)
                .is_err()
            {
                println!("Failed to create memory region at 0x{:x}", start_addr);
            }
        }

        executor.current_address = Some(0x123);
        executor
    }

    #[test]
    fn test_handle_float_nan() {
        let mut executor = setup_executor();

        // Create a NaN value properly using SymbolicVar::Float
        let nan_bits = f64::NAN.to_bits();
        let nan_float = Float::from_f64(executor.context, f64::NAN);

        let nan_concolic_var = ConcolicVar {
            concrete: ConcreteVar::Int(nan_bits),
            symbolic: SymbolicVar::Float(nan_float),
            ctx: executor.context,
        };

        executor
            .unique_variables
            .insert("Unique(0x1)".to_string(), nan_concolic_var);

        let instruction = Inst {
            opcode: Opcode::FloatNaN,
            output: Some(Varnode {
                var: Var::Unique(0x2),
                size: Size::Byte, // Boolean result, so use Byte size
            }),
            inputs: vec![Varnode {
                var: Var::Unique(0x1),
                size: Size::Quad,
            }],
        };

        let result = handle_float_nan(&mut executor, instruction);
        assert!(
            result.is_ok(),
            "Float NaN detection should succeed: {:?}",
            result
        );

        let result_var = executor.unique_variables.get("Unique(0x2)").unwrap();
        // The result should be a boolean indicating NaN detection
        match &result_var.concrete {
            ConcreteVar::Bool(b) => assert!(*b, "The result of NaN check should be true."),
            ConcreteVar::Int(i) => assert!(
                *i != 0,
                "The result of NaN check should be non-zero (true)."
            ),
            _ => panic!("Unexpected concrete type for NaN check result"),
        }
    }

    #[test]
    fn test_handle_float_equal() {
        let mut executor = setup_executor();

        // Setup two floating-point numbers using proper Float types
        let input0 = 2.0_f64;
        let input1 = 2.0_f64;
        let input0_bits = input0.to_bits();
        let input1_bits = input1.to_bits();

        let input0_var = ConcolicVar {
            concrete: ConcreteVar::Int(input0_bits),
            symbolic: SymbolicVar::Float(Float::from_f64(executor.context, input0)),
            ctx: executor.context,
        };
        let input1_var = ConcolicVar {
            concrete: ConcreteVar::Int(input1_bits),
            symbolic: SymbolicVar::Float(Float::from_f64(executor.context, input1)),
            ctx: executor.context,
        };

        executor
            .unique_variables
            .insert("Unique(0x100)".to_string(), input0_var);
        executor
            .unique_variables
            .insert("Unique(0x101)".to_string(), input1_var);

        let instruction = Inst {
            opcode: Opcode::FloatEqual,
            output: Some(Varnode {
                var: Var::Unique(0x102),
                size: Size::Byte, // Boolean result
            }),
            inputs: vec![
                Varnode {
                    var: Var::Unique(0x100),
                    size: Size::Quad,
                },
                Varnode {
                    var: Var::Unique(0x101),
                    size: Size::Quad,
                },
            ],
        };

        let result = handle_float_equal(&mut executor, instruction);
        assert!(result.is_ok(), "FLOAT_EQUAL should succeed: {:?}", result);

        let result_var = executor.unique_variables.get("Unique(0x102)").unwrap();
        match &result_var.concrete {
            ConcreteVar::Bool(b) => assert!(*b, "FLOAT_EQUAL should return true for equal inputs."),
            ConcreteVar::Int(i) => assert!(
                *i != 0,
                "FLOAT_EQUAL should return non-zero (true) for equal inputs."
            ),
            _ => panic!("Unexpected concrete type for FLOAT_EQUAL result"),
        }
    }

    #[test]
    fn test_handle_float_less() {
        let mut executor = setup_executor();

        // Setup two floating-point numbers for comparison
        let input0 = 100.0_f64;
        let input1 = 200.0_f64;
        let input0_bits = input0.to_bits();
        let input1_bits = input1.to_bits();

        let input0_var = ConcolicVar {
            concrete: ConcreteVar::Int(input0_bits),
            symbolic: SymbolicVar::Float(Float::from_f64(executor.context, input0)),
            ctx: executor.context,
        };
        let input1_var = ConcolicVar {
            concrete: ConcreteVar::Int(input1_bits),
            symbolic: SymbolicVar::Float(Float::from_f64(executor.context, input1)),
            ctx: executor.context,
        };

        executor
            .unique_variables
            .insert("Unique(0x100)".to_string(), input0_var);
        executor
            .unique_variables
            .insert("Unique(0x101)".to_string(), input1_var);

        let instruction = Inst {
            opcode: Opcode::FloatLess,
            output: Some(Varnode {
                var: Var::Unique(0x102),
                size: Size::Byte, // Boolean result
            }),
            inputs: vec![
                Varnode {
                    var: Var::Unique(0x100),
                    size: Size::Quad,
                },
                Varnode {
                    var: Var::Unique(0x101),
                    size: Size::Quad,
                },
            ],
        };

        let result = handle_float_less(&mut executor, instruction);
        assert!(result.is_ok(), "FLOAT_LESS should succeed: {:?}", result);

        let result_var = executor.unique_variables.get("Unique(0x102)").unwrap();
        match &result_var.concrete {
            ConcreteVar::Bool(b) => {
                assert!(*b, "FLOAT_LESS should return true for input0 < input1.")
            }
            ConcreteVar::Int(i) => assert!(
                *i != 0,
                "FLOAT_LESS should return non-zero (true) for input0 < input1."
            ),
            _ => panic!("Unexpected concrete type for FLOAT_LESS result"),
        }
    }

    #[test]
    fn test_handle_float_not_equal() {
        let mut executor = setup_executor();

        // Setup two different floating-point numbers
        let input0 = 2.0_f64;
        let input1 = 3.0_f64;
        let input0_bits = input0.to_bits();
        let input1_bits = input1.to_bits();

        let input0_var = ConcolicVar {
            concrete: ConcreteVar::Int(input0_bits),
            symbolic: SymbolicVar::Float(Float::from_f64(executor.context, input0)),
            ctx: executor.context,
        };
        let input1_var = ConcolicVar {
            concrete: ConcreteVar::Int(input1_bits),
            symbolic: SymbolicVar::Float(Float::from_f64(executor.context, input1)),
            ctx: executor.context,
        };

        executor
            .unique_variables
            .insert("Unique(0x200)".to_string(), input0_var);
        executor
            .unique_variables
            .insert("Unique(0x201)".to_string(), input1_var);

        let instruction = Inst {
            opcode: Opcode::FloatEqual,
            output: Some(Varnode {
                var: Var::Unique(0x202),
                size: Size::Byte,
            }),
            inputs: vec![
                Varnode {
                    var: Var::Unique(0x200),
                    size: Size::Quad,
                },
                Varnode {
                    var: Var::Unique(0x201),
                    size: Size::Quad,
                },
            ],
        };

        let result = handle_float_equal(&mut executor, instruction);
        assert!(
            result.is_ok(),
            "FLOAT_EQUAL should succeed for different values: {:?}",
            result
        );

        let result_var = executor.unique_variables.get("Unique(0x202)").unwrap();
        match &result_var.concrete {
            ConcreteVar::Bool(b) => {
                assert!(!*b, "FLOAT_EQUAL should return false for different inputs.")
            }
            ConcreteVar::Int(i) => assert!(
                *i == 0,
                "FLOAT_EQUAL should return zero (false) for different inputs."
            ),
            _ => panic!("Unexpected concrete type for FLOAT_EQUAL result"),
        }
    }

    #[test]
    fn test_handle_float_less_false() {
        let mut executor = setup_executor();

        // Setup two floating-point numbers where first is greater than second
        let input0 = 300.0_f64;
        let input1 = 200.0_f64;
        let input0_bits = input0.to_bits();
        let input1_bits = input1.to_bits();

        let input0_var = ConcolicVar {
            concrete: ConcreteVar::Int(input0_bits),
            symbolic: SymbolicVar::Float(Float::from_f64(executor.context, input0)),
            ctx: executor.context,
        };
        let input1_var = ConcolicVar {
            concrete: ConcreteVar::Int(input1_bits),
            symbolic: SymbolicVar::Float(Float::from_f64(executor.context, input1)),
            ctx: executor.context,
        };

        executor
            .unique_variables
            .insert("Unique(0x300)".to_string(), input0_var);
        executor
            .unique_variables
            .insert("Unique(0x301)".to_string(), input1_var);

        let instruction = Inst {
            opcode: Opcode::FloatLess,
            output: Some(Varnode {
                var: Var::Unique(0x302),
                size: Size::Byte,
            }),
            inputs: vec![
                Varnode {
                    var: Var::Unique(0x300),
                    size: Size::Quad,
                },
                Varnode {
                    var: Var::Unique(0x301),
                    size: Size::Quad,
                },
            ],
        };

        let result = handle_float_less(&mut executor, instruction);
        assert!(result.is_ok(), "FLOAT_LESS should succeed: {:?}", result);

        let result_var = executor.unique_variables.get("Unique(0x302)").unwrap();
        match &result_var.concrete {
            ConcreteVar::Bool(b) => {
                assert!(!*b, "FLOAT_LESS should return false for input0 > input1.")
            }
            ConcreteVar::Int(i) => assert!(
                *i == 0,
                "FLOAT_LESS should return zero (false) for input0 > input1."
            ),
            _ => panic!("Unexpected concrete type for FLOAT_LESS result"),
        }
    }

    fn seed_unique_bits(
        executor: &mut ConcolicExecutor<'static>,
        id: u64,
        bits: u64,
        bit_size: u32,
    ) {
        let bv = z3::ast::BV::from_u64(executor.context, bits, bit_size);
        let var = ConcolicVar::new_concrete_and_symbolic_int(bits, bv, executor.context);
        executor
            .unique_variables
            .insert(format!("Unique(0x{:x})", id), var);
    }

    fn read_unique_u64(executor: &ConcolicExecutor<'static>, id: u64) -> u64 {
        executor
            .unique_variables
            .get(&format!("Unique(0x{:x})", id))
            .expect("missing unique output")
            .concrete
            .to_u64()
    }

    fn read_unique_bool(executor: &ConcolicExecutor<'static>, id: u64) -> bool {
        match &executor
            .unique_variables
            .get(&format!("Unique(0x{:x})", id))
            .expect("missing unique bool output")
            .concrete
        {
            ConcreteVar::Bool(b) => *b,
            ConcreteVar::Int(i) => *i != 0,
            other => panic!("unexpected concrete type: {:?}", other),
        }
    }

    fn exec_inst(executor: &mut ConcolicExecutor<'static>, inst: Inst) -> Result<(), String> {
        let map = std::collections::BTreeMap::new();
        executor.execute_instruction(inst, 0x123, 0x127, &map)
    }

    #[test]
    fn test_float_div_f64_and_f32() {
        let mut executor = setup_executor();

        // Issue #58: divsd %xmm1, %xmm2 -> FloatDiv with two 64-bit inputs and 64-bit output.
        seed_unique_bits(&mut executor, 0x400, 15.0_f64.to_bits(), 64);
        seed_unique_bits(&mut executor, 0x401, 4.0_f64.to_bits(), 64);
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::FloatDiv,
                output: Some(Varnode {
                    var: Var::Unique(0x402),
                    size: Size::Quad,
                }),
                inputs: vec![
                    Varnode {
                        var: Var::Unique(0x400),
                        size: Size::Quad,
                    },
                    Varnode {
                        var: Var::Unique(0x401),
                        size: Size::Quad,
                    },
                ],
            },
        )
        .expect("FloatDiv f64 should succeed");
        assert_eq!(f64::from_bits(read_unique_u64(&executor, 0x402)), 3.75_f64);

        // Division by zero yields +Inf (IEEE-754), 0.0 / 0.0 yields NaN.
        seed_unique_bits(&mut executor, 0x403, 1.0_f64.to_bits(), 64);
        seed_unique_bits(&mut executor, 0x404, 0.0_f64.to_bits(), 64);
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::FloatDiv,
                output: Some(Varnode {
                    var: Var::Unique(0x405),
                    size: Size::Quad,
                }),
                inputs: vec![
                    Varnode {
                        var: Var::Unique(0x403),
                        size: Size::Quad,
                    },
                    Varnode {
                        var: Var::Unique(0x404),
                        size: Size::Quad,
                    },
                ],
            },
        )
        .expect("FloatDiv by zero should succeed");
        assert_eq!(
            f64::from_bits(read_unique_u64(&executor, 0x405)),
            f64::INFINITY
        );

        seed_unique_bits(&mut executor, 0x406, 0.0_f64.to_bits(), 64);
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::FloatDiv,
                output: Some(Varnode {
                    var: Var::Unique(0x407),
                    size: Size::Quad,
                }),
                inputs: vec![
                    Varnode {
                        var: Var::Unique(0x406),
                        size: Size::Quad,
                    },
                    Varnode {
                        var: Var::Unique(0x404),
                        size: Size::Quad,
                    },
                ],
            },
        )
        .expect("FloatDiv 0/0 should succeed");
        assert!(f64::from_bits(read_unique_u64(&executor, 0x407)).is_nan());

        // 32-bit float division.
        seed_unique_bits(&mut executor, 0x410, 9.0_f32.to_bits() as u64, 32);
        seed_unique_bits(&mut executor, 0x411, 2.0_f32.to_bits() as u64, 32);
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::FloatDiv,
                output: Some(Varnode {
                    var: Var::Unique(0x412),
                    size: Size::Word,
                }),
                inputs: vec![
                    Varnode {
                        var: Var::Unique(0x410),
                        size: Size::Word,
                    },
                    Varnode {
                        var: Var::Unique(0x411),
                        size: Size::Word,
                    },
                ],
            },
        )
        .expect("FloatDiv f32 should succeed");
        assert_eq!(
            f32::from_bits(read_unique_u64(&executor, 0x412) as u32),
            4.5_f32
        );
    }

    #[test]
    fn test_float_add_sub_mult() {
        let mut executor = setup_executor();
        seed_unique_bits(&mut executor, 0x420, 6.5_f64.to_bits(), 64);
        seed_unique_bits(&mut executor, 0x421, 2.0_f64.to_bits(), 64);

        for (opcode, out_id, expected) in [
            (Opcode::FloatAdd, 0x422, 8.5_f64),
            (Opcode::FloatSub, 0x423, 4.5_f64),
            (Opcode::FloatMult, 0x424, 13.0_f64),
        ] {
            exec_inst(
                &mut executor,
                Inst {
                    opcode,
                    output: Some(Varnode {
                        var: Var::Unique(out_id),
                        size: Size::Quad,
                    }),
                    inputs: vec![
                        Varnode {
                            var: Var::Unique(0x420),
                            size: Size::Quad,
                        },
                        Varnode {
                            var: Var::Unique(0x421),
                            size: Size::Quad,
                        },
                    ],
                },
            )
            .expect("binary float op should succeed");
            assert_eq!(f64::from_bits(read_unique_u64(&executor, out_id)), expected);
        }
    }

    #[test]
    fn test_float_unary_ops_and_conversions() {
        let mut executor = setup_executor();

        // FloatAbs and FloatNeg on -3.25_f64
        seed_unique_bits(&mut executor, 0x430, (-3.25_f64).to_bits(), 64);
        for (opcode, out_id, expected) in [
            (Opcode::FloatAbs, 0x431, 3.25_f64),
            (Opcode::FloatNeg, 0x432, 3.25_f64),
            (Opcode::FloatFloor, 0x433, -4.0_f64),
            (Opcode::Ceil, 0x434, -3.0_f64),
        ] {
            exec_inst(
                &mut executor,
                Inst {
                    opcode,
                    output: Some(Varnode {
                        var: Var::Unique(out_id),
                        size: Size::Quad,
                    }),
                    inputs: vec![Varnode {
                        var: Var::Unique(0x430),
                        size: Size::Quad,
                    }],
                },
            )
            .expect("unary float op should succeed");
            assert_eq!(f64::from_bits(read_unique_u64(&executor, out_id)), expected);
        }

        // FloatSqrt on 9.0_f64 and Round (ties to even) on 2.5_f64 and 3.5_f64
        seed_unique_bits(&mut executor, 0x435, 9.0_f64.to_bits(), 64);
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::FloatSqrt,
                output: Some(Varnode {
                    var: Var::Unique(0x436),
                    size: Size::Quad,
                }),
                inputs: vec![Varnode {
                    var: Var::Unique(0x435),
                    size: Size::Quad,
                }],
            },
        )
        .expect("FloatSqrt should succeed");
        assert_eq!(f64::from_bits(read_unique_u64(&executor, 0x436)), 3.0_f64);

        seed_unique_bits(&mut executor, 0x437, 2.5_f64.to_bits(), 64);
        seed_unique_bits(&mut executor, 0x438, 3.5_f64.to_bits(), 64);
        for (in_id, out_id, expected) in [(0x437, 0x439, 2.0_f64), (0x438, 0x43a, 4.0_f64)] {
            exec_inst(
                &mut executor,
                Inst {
                    opcode: Opcode::Round,
                    output: Some(Varnode {
                        var: Var::Unique(out_id),
                        size: Size::Quad,
                    }),
                    inputs: vec![Varnode {
                        var: Var::Unique(in_id),
                        size: Size::Quad,
                    }],
                },
            )
            .expect("Round should succeed");
            assert_eq!(f64::from_bits(read_unique_u64(&executor, out_id)), expected);
        }

        // Float2Float: f32 -> f64 and f64 -> f32
        seed_unique_bits(&mut executor, 0x440, 1.5_f32.to_bits() as u64, 32);
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::Float2Float,
                output: Some(Varnode {
                    var: Var::Unique(0x441),
                    size: Size::Quad,
                }),
                inputs: vec![Varnode {
                    var: Var::Unique(0x440),
                    size: Size::Word,
                }],
            },
        )
        .expect("Float2Float 32->64 should succeed");
        assert_eq!(f64::from_bits(read_unique_u64(&executor, 0x441)), 1.5_f64);

        seed_unique_bits(&mut executor, 0x442, (-7.25_f64).to_bits(), 64);
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::Float2Float,
                output: Some(Varnode {
                    var: Var::Unique(0x443),
                    size: Size::Word,
                }),
                inputs: vec![Varnode {
                    var: Var::Unique(0x442),
                    size: Size::Quad,
                }],
            },
        )
        .expect("Float2Float 64->32 should succeed");
        assert_eq!(
            f32::from_bits(read_unique_u64(&executor, 0x443) as u32),
            -7.25_f32
        );
    }

    #[test]
    fn test_float_lessequal_and_notequal_including_nan() {
        let mut executor = setup_executor();
        seed_unique_bits(&mut executor, 0x450, 2.0_f64.to_bits(), 64);
        seed_unique_bits(&mut executor, 0x451, 2.0_f64.to_bits(), 64);
        seed_unique_bits(&mut executor, 0x452, 3.0_f64.to_bits(), 64);
        seed_unique_bits(&mut executor, 0x453, f64::NAN.to_bits(), 64);

        let cases = [
            (Opcode::FloatLessEqual, 0x450, 0x451, 0x460, true),
            (Opcode::FloatLessEqual, 0x452, 0x450, 0x461, false),
            (Opcode::FloatLessEqual, 0x453, 0x450, 0x462, false),
            (Opcode::FloatNotEqual, 0x450, 0x451, 0x463, false),
            (Opcode::FloatNotEqual, 0x450, 0x452, 0x464, true),
            (Opcode::FloatNotEqual, 0x453, 0x453, 0x465, true),
        ];

        for (opcode, a, b, out_id, expected) in cases {
            exec_inst(
                &mut executor,
                Inst {
                    opcode,
                    output: Some(Varnode {
                        var: Var::Unique(out_id),
                        size: Size::Byte,
                    }),
                    inputs: vec![
                        Varnode {
                            var: Var::Unique(a),
                            size: Size::Quad,
                        },
                        Varnode {
                            var: Var::Unique(b),
                            size: Size::Quad,
                        },
                    ],
                },
            )
            .expect("float comparison should succeed");
            assert_eq!(read_unique_bool(&executor, out_id), expected);
        }
    }

    #[test]
    fn test_symbolic_float_abs_neg_and_comparisons() {
        use z3::{ast::Ast, SatResult, Solver};

        let mut executor = setup_executor();
        let ctx = executor.context;

        // Symbolic f64 input x (concrete value 1.0)
        let sym_x = z3::ast::BV::new_const(ctx, "sym_x", 64);
        executor.unique_variables.insert(
            "Unique(0x500)".to_string(),
            ConcolicVar::new_concrete_and_symbolic_int(1.0_f64.to_bits(), sym_x.clone(), ctx),
        );

        // FloatNeg preserves symbolic taint: neg(x) == 2.0 forces x == -2.0.
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::FloatNeg,
                output: Some(Varnode {
                    var: Var::Unique(0x501),
                    size: Size::Quad,
                }),
                inputs: vec![Varnode {
                    var: Var::Unique(0x500),
                    size: Size::Quad,
                }],
            },
        )
        .expect("symbolic FloatNeg should succeed");
        let neg_bv = executor
            .unique_variables
            .get("Unique(0x501)")
            .unwrap()
            .symbolic
            .to_bv(ctx);
        let s = Solver::new(ctx);
        s.assert(&neg_bv._eq(&z3::ast::BV::from_u64(ctx, 2.0_f64.to_bits(), 64)));
        assert_eq!(s.check(), SatResult::Sat);
        let model = s.get_model().unwrap();
        let solved_x = model.eval(&sym_x, true).unwrap().as_u64().unwrap();
        assert_eq!(f64::from_bits(solved_x), -2.0_f64);

        // FloatAbs preserves symbolic taint: abs(x) == 3.5 is satisfied by -3.5.
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::FloatAbs,
                output: Some(Varnode {
                    var: Var::Unique(0x502),
                    size: Size::Quad,
                }),
                inputs: vec![Varnode {
                    var: Var::Unique(0x500),
                    size: Size::Quad,
                }],
            },
        )
        .expect("symbolic FloatAbs should succeed");
        let abs_bv = executor
            .unique_variables
            .get("Unique(0x502)")
            .unwrap()
            .symbolic
            .to_bv(ctx);
        let s = Solver::new(ctx);
        s.assert(&abs_bv._eq(&z3::ast::BV::from_u64(ctx, 3.5_f64.to_bits(), 64)));
        s.assert(&sym_x._eq(&z3::ast::BV::from_u64(ctx, (-3.5_f64).to_bits(), 64)));
        assert_eq!(s.check(), SatResult::Sat);

        // Symbolic FloatLess: x < 0.0 is satisfied by -1.0, UNSAT for -0.0 and NaN.
        seed_unique_bits(&mut executor, 0x503, 0.0_f64.to_bits(), 64);
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::FloatLess,
                output: Some(Varnode {
                    var: Var::Unique(0x504),
                    size: Size::Byte,
                }),
                inputs: vec![
                    Varnode {
                        var: Var::Unique(0x500),
                        size: Size::Quad,
                    },
                    Varnode {
                        var: Var::Unique(0x503),
                        size: Size::Quad,
                    },
                ],
            },
        )
        .expect("symbolic FloatLess should succeed");
        let lt_bool = executor
            .unique_variables
            .get("Unique(0x504)")
            .unwrap()
            .symbolic
            .to_bool();

        // x == -1.0 -> -1.0 < 0.0 is SAT
        let s = Solver::new(ctx);
        s.assert(&lt_bool);
        s.assert(&sym_x._eq(&z3::ast::BV::from_u64(ctx, (-1.0_f64).to_bits(), 64)));
        assert_eq!(s.check(), SatResult::Sat);

        // x == -0.0 -> -0.0 < +0.0 must be UNSAT
        let s = Solver::new(ctx);
        s.assert(&lt_bool);
        s.assert(&sym_x._eq(&z3::ast::BV::from_u64(ctx, (-0.0_f64).to_bits(), 64)));
        assert_eq!(s.check(), SatResult::Unsat);

        // x == NaN -> NaN < 0.0 must be UNSAT
        let s = Solver::new(ctx);
        s.assert(&lt_bool);
        s.assert(&sym_x._eq(&z3::ast::BV::from_u64(ctx, f64::NAN.to_bits(), 64)));
        assert_eq!(s.check(), SatResult::Unsat);

        // Symbolic FloatEqual: x == +0.0 is SAT for x == -0.0 and UNSAT for NaN.
        exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::FloatEqual,
                output: Some(Varnode {
                    var: Var::Unique(0x505),
                    size: Size::Byte,
                }),
                inputs: vec![
                    Varnode {
                        var: Var::Unique(0x500),
                        size: Size::Quad,
                    },
                    Varnode {
                        var: Var::Unique(0x503),
                        size: Size::Quad,
                    },
                ],
            },
        )
        .expect("symbolic FloatEqual should succeed");
        let eq_bool = executor
            .unique_variables
            .get("Unique(0x505)")
            .unwrap()
            .symbolic
            .to_bool();

        let s = Solver::new(ctx);
        s.assert(&eq_bool);
        s.assert(&sym_x._eq(&z3::ast::BV::from_u64(ctx, (-0.0_f64).to_bits(), 64)));
        assert_eq!(s.check(), SatResult::Sat);

        let s = Solver::new(ctx);
        s.assert(&eq_bool);
        s.assert(&sym_x._eq(&z3::ast::BV::from_u64(ctx, f64::NAN.to_bits(), 64)));
        assert_eq!(s.check(), SatResult::Unsat);
    }

    #[test]
    fn test_unimplemented_opcode_returns_err_instead_of_panicking() {
        let mut executor = setup_executor();
        let res = exec_inst(
            &mut executor,
            Inst {
                opcode: Opcode::Blank,
                output: None,
                inputs: vec![],
            },
        );
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("not implemented yet"));
    }
}
