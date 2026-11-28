with Interfaces;
package body Warden.Policy with
  SPARK_Mode
is
use type Interfaces.Unsigned_8;

   -------------
   -- Permits --
   -------------

   function Permits (Request : Modbus.Fields) return Boolean is
      
   begin
      return Request.Function_Code = 1
  or else Request.Function_Code = 2
  or else Request.Function_Code = 3
  or else Request.Function_Code = 4
  or else Request.Function_Code = 5;
   end Permits;

end Warden.Policy;
