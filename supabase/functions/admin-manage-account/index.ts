import { withSupabase } from "npm:@supabase/server";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
};

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders });
}

const userHandler = withSupabase({ auth: "user" }, async (req, ctx) => {
  if (req.method !== "POST") return json({ error: "طريقة الطلب غير مدعومة" }, 405);
  try {
    const actorId = String(ctx.userClaims?.id || ctx.userClaims?.sub || ctx.jwtClaims?.sub || '');
    if (!actorId) return json({ error: "يلزم تسجيل الدخول" }, 401);
    const { data: actor, error: actorError } = await ctx.supabase
      .from("user_profiles").select("role").eq("id", actorId).maybeSingle();
    if (actorError || actor?.role !== "admin") return json({ error: "هذه العملية متاحة للإدارة فقط" }, 403);

    const body = await req.json();
    const action = String(body.action || "");
    const admin = ctx.supabaseAdmin;
    const allowedRoles = ["parent", "teacher", "supervisor", "screen", "counselor", "deputy"];

    if (action === "approve-parent-signup" || action === "reject-parent-signup") {
      const requestId = String(body.id || "");
      if (!/^[0-9a-f-]{36}$/i.test(requestId)) return json({ error: "معرّف الطلب غير صحيح" }, 400);
      const { data: signup, error: signupError } = await admin.from("parent_signup_requests")
        .select("*").eq("id", requestId).maybeSingle();
      if (signupError || !signup) return json({ error: "طلب التسجيل غير موجود" }, 404);
      if (signup.status !== "pending") return json({ error: "تمت مراجعة هذا الطلب مسبقاً" }, 409);

      if (action === "reject-parent-signup") {
        const { error } = await admin.from("parent_signup_requests").update({
          status: "rejected", reviewed_at: new Date().toISOString(), reviewed_by: actorId,
        }).eq("id", requestId).eq("status", "pending");
        if (error) return json({ error: error.message }, 400);
        return json({ ok: true, status: "rejected" });
      }

      if (!signup.user_id) return json({ error: "حساب ولي الأمر المرتبط بالطلب غير موجود" }, 400);
      const { data: duplicateParent, error: duplicateError } = await admin.from("user_profiles")
        .select("id").eq("id_no", signup.id_no).limit(1);
      if (duplicateError) return json({ error: duplicateError.message }, 400);
      if (duplicateParent?.length) return json({ error: "رقم الهوية مرتبط بحساب ولي أمر آخر" }, 409);
      const { data: classRows, error: classError } = await admin.from("school_data")
        .select("payload").eq("record_type", "class");
      if (classError) return json({ error: classError.message }, 400);
      const knownClasses = new Set((classRows || []).map((row: { payload: Record<string, unknown> }) => String(row.payload?.name || "")));
      const children = Array.isArray(signup.children) ? signup.children : [];
      if (!children.length || children.some((child: { class_name?: string }) => !knownClasses.has(String(child.class_name || "")))) {
        return json({ error: "الفصل الذي كتبه ولي الأمر غير مسجل بعد. أضف هذا الفصل من تبويب الفصول، ثم أعد قبول الطلب." }, 409);
      }

      const { error: profileError } = await admin.from("user_profiles").insert({
        id: signup.user_id, username: signup.email, display_name: signup.display_name,
        role: "parent", phone: signup.phone, id_no: signup.id_no, class_name: "", class_names: [],
      });
      if (profileError) return json({ error: profileError.message }, 400);

      const students = children.map((child: { name: string; id_no?: string; class_name: string }) => {
        const studentId = crypto.randomUUID();
        return {
          id: "student:" + studentId, record_type: "student", parent_id: signup.user_id,
          class_name: child.class_name,
          payload: { id: studentId, name: child.name, idNo: child.id_no || "", cls: child.class_name, parent: signup.user_id, photo: "" },
        };
      });
      const { error: studentsError } = await admin.from("school_data").insert(students);
      if (studentsError) {
        await admin.from("user_profiles").delete().eq("id", signup.user_id);
        return json({ error: studentsError.message }, 400);
      }
      const { error: reviewError } = await admin.from("parent_signup_requests").update({
        status: "approved", reviewed_at: new Date().toISOString(), reviewed_by: actorId,
      }).eq("id", requestId).eq("status", "pending");
      if (reviewError) {
        await admin.from("school_data").delete().in("id", students.map((student: { id: string }) => student.id));
        await admin.from("user_profiles").delete().eq("id", signup.user_id);
        return json({ error: reviewError.message }, 400);
      }
      return json({ ok: true, status: "approved", students_created: students.length });
    }

    if (action === "create") {
      const username = String(body.username || "").trim().toLowerCase();
      const name = String(body.display_name || "").trim();
      const role = String(body.role || "");
      const password = String(body.password || "");
      if (!/^[a-z0-9._-]{3,50}$/.test(username)) return json({ error: "اسم المستخدم يجب أن يتكون من 3 إلى 50 حرفاً إنجليزياً أو رقماً" }, 400);
      if (!name || !allowedRoles.includes(role)) return json({ error: "الاسم أو الدور غير صحيح" }, 400);
      if (password.length < 10) return json({ error: "كلمة المرور يجب ألا تقل عن 10 خانات" }, 400);
      const email = username + "@almajd.local";
      const { data: created, error: createError } = await admin.auth.admin.createUser({
        email, password, email_confirm: true,
        user_metadata: { display_name: name, username, role },
      });
      if (createError || !created.user) return json({ error: createError?.message || "تعذر إنشاء حساب الدخول" }, 400);
      const className = String(body.class_name || "").trim();
      const classNames = Array.isArray(body.class_names) ? body.class_names.map((x: unknown) => String(x).trim()).filter(Boolean) : (className ? [className] : []);
      const { error: profileError } = await admin.from("user_profiles").insert({
        id: created.user.id, username, display_name: name, role,
        teaching_band: String(body.teaching_band || ''),
        phone: String(body.phone || "").trim(),
        id_no: String(body.id_no || "").trim(),
        class_name: className, class_names: classNames,
      });
      if (profileError) {
        await admin.auth.admin.deleteUser(created.user.id);
        return json({ error: profileError.message || "تعذر حفظ بيانات الحساب" }, 400);
      }
      return json({ ok: true, id: created.user.id, username });
    }

    if (action === "update" || action === "delete") {
      const id = String(body.id || "");
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json({ error: "معرّف الحساب غير صحيح" }, 400);
      const { data: target, error: targetError } = await admin.from("user_profiles")
        .select("id,username,role").eq("id", id).maybeSingle();
      if (targetError || !target) return json({ error: "الحساب غير موجود" }, 404);
      if (target.role === "admin" || id === actorId) return json({ error: "لا يمكن تعديل أو حذف حساب الإدارة الحالي" }, 403);

      if (action === "delete") {
        if (target.role === "parent") {
          const { data: children, error: childError } = await admin.from("school_data")
            .select("id").eq("record_type", "student").eq("parent_id", id).limit(1);
          if (childError) return json({ error: childError.message }, 400);
          if (children?.length) return json({ error: "انقل أبناء ولي الأمر إلى ولي أمر آخر أولاً" }, 409);
        }
        const { error } = await admin.auth.admin.deleteUser(id);
        if (error) return json({ error: error.message }, 400);
        return json({ ok: true });
      }

      const profileUpdate: Record<string, unknown> = {};
      for (const key of ["display_name", "phone", "id_no", "class_name", "class_names", "teaching_band"]) {
        if (Object.prototype.hasOwnProperty.call(body, key)) profileUpdate[key] = body[key] == null ? ({phone:'',id_no:'',class_name:'',class_names:[],teaching_band:''}[key] ?? body[key]) : body[key];
      }
      if (Object.prototype.hasOwnProperty.call(body, "role")) {
        const role = String(body.role || "");
        if (!allowedRoles.includes(role)) return json({ error: "الدور المطلوب غير مسموح" }, 400);
        profileUpdate.role = role;
      }
      const username = Object.prototype.hasOwnProperty.call(body, "username")
        ? String(body.username || "").trim().toLowerCase() : target.username;
      if (!/^[a-z0-9._-]{3,50}$/.test(username)) return json({ error: "اسم المستخدم غير صحيح" }, 400);
      const password = String(body.password || "");
      if (password && password.length < 10) return json({ error: "كلمة المرور الجديدة يجب ألا تقل عن 10 خانات" }, 400);
      profileUpdate.username = username;
      if (body.display_name !== undefined && !String(body.display_name).trim()) return json({ error: "الاسم لا يمكن أن يكون فارغاً" }, 400);
      const authUpdate: Record<string, unknown> = {};
      if (username !== target.username) {
        authUpdate.email = username + "@almajd.local";
        authUpdate.email_confirm = true;
      }
      if (password) authUpdate.password = password;
      if (Object.keys(authUpdate).length) {
        const { error } = await admin.auth.admin.updateUserById(id, authUpdate);
        if (error) return json({ error: error.message }, 400);
      }
      const { error } = await admin.from("user_profiles").update(profileUpdate).eq("id", id);
      if (error) return json({ error: error.message }, 400);
      return json({ ok: true, username });
    }
    return json({ error: "العملية غير معروفة" }, 400);
  } catch (error) {
    return json({ error: error instanceof Error ? error.message : "حدث خطأ غير متوقع" }, 500);
  }
});

Deno.serve((req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  return userHandler(req);
});
