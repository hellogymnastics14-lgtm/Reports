/* REA + Ghidra 12.2 decompilation of /projects/superbia-re/libtrampoline.so
 * SHA-256 50506346d08f40a483df80025b62246298816ebf344ec3ccdb854a14582bdd35
 * Evidence: ev_b2e9fd588a826861ad9bb4fc764efe5392933f70255cde060da15fdd49c3dee3
 * Bundle: rea_ghidra_evidence.json
 */

/* WARNING: Removing unreachable block (ram,0x001047f8) */
void entry(void)
{
  code *UNRECOVERED_JUMPTABLE;
  UNRECOVERED_JUMPTABLE = (code *)__libc_init();
  if (UNRECOVERED_JUMPTABLE == (code *)0x0) {
    return;
  }
  /* WARNING: Could not recover jumptable at 0x00104820. Too many branches */
  /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}

void FUN_00104828(undefined8 param_1)
{
  __cxa_atexit(0x104814,param_1,&DAT_0010cc50);
  return;
}

/* WARNING: Removing unreachable block (ram,0x0010486c) */
/* WARNING: Removing unreachable block (ram,0x00104870) */
void FUN_00104844(void)
{
  return;
}

undefined8 FUN_00104898(int param_1,undefined8 *param_2)
{
  long lVar1;
  code *UNRECOVERED_JUMPTABLE;
  undefined8 uVar2;
  long lVar3;
  long lVar4;

  lVar4 = tpidr_el0;
  lVar3 = *(long *)(lVar4 + 0x28);
  if (param_1 + -1 == 0 || param_1 < 1) {
    __android_log_print(7,"crashpad_trampoline","usage: %s <path>",*param_2);
    lVar4 = *(long *)(lVar4 + 0x28);
  }
  else {
    lVar1 = dlopen(param_2[1],0x101);
    if (lVar1 == 0) {
      uVar2 = dlerror();
      __android_log_print(7,"crashpad_trampoline","dlopen: %s",uVar2);
      lVar4 = *(long *)(lVar4 + 0x28);
    }
    else {
      UNRECOVERED_JUMPTABLE = (code *)dlsym(lVar1,"CrashpadHandlerMain");
      if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
        if (*(long *)(lVar4 + 0x28) == lVar3) {
          /* WARNING: Could not recover jumptable at 0x00104940. Too many branches */
          /* WARNING: Treating indirect jump as call */
          uVar2 = (*UNRECOVERED_JUMPTABLE)(param_1 + -1,param_2 + 1);
          return uVar2;
        }
        goto LAB_001049bc;
      }
      uVar2 = dlerror();
      __android_log_print(7,"crashpad_trampoline","dlsym: %s",uVar2);
      lVar4 = *(long *)(lVar4 + 0x28);
    }
  }
  if (lVar4 == lVar3) {
    return 1;
  }
LAB_001049bc:
  /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

void FUN_001049c0(void)
{
  (*(code *)(undefined *)0x0)();
  return;
}
