CREATE OR REPLACE FUNCTION bm_private.pos_admin(p_workspace uuid, p_action text, p_alias text, p_pin text, p_role text, p_permissions text[], p_hours integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare actor uuid:=auth.uid(); a text:=upper(trim(coalesce(p_alias,''))); result jsonb; current_role text;
begin
 if actor is null or not exists(select 1 from public.bm_members where workspace_id=p_workspace and user_id=actor and role='admin' and active and (expires_at is null or expires_at>now())) then raise exception 'No autorizado' using errcode='42501';end if;
 if p_action='list' then
 select coalesce(jsonb_agg(jsonb_build_object('alias',alias,'role',role,'permissions',permissions,'locked',locked,'failures',failures,'active',active,'expires_at',expires_at,'expired',expires_at is not null and expires_at<=now(),'status',case when not active then 'revoked' when expires_at is not null and expires_at<=now() then 'expired' when locked then 'locked' when cardinality(permissions)=0 then 'no_permissions' else 'active' end) order by alias),'[]'::jsonb) into result from bm_private.pos_accounts where workspace_id=p_workspace;return result;
 end if;
 if a !~ '^[A-Z0-9_-]{3,24}$' then raise exception 'Apodo invalido';end if;
 if p_action='create' then
 if p_role is null or p_role not in ('admin','cashier') or p_permissions is null or not(p_permissions <@ array['sales','cash','history','prices','inventory','stats']::text[]) then raise exception 'Permisos invalidos';end if;
 if p_pin is null or p_pin !~ '^[0-9]{6,12}$' or p_pin ~ '^([0-9])\1+$' or p_pin in ('123456','654321','12345678','87654321','123456789','987654321','1234567890','012345','121212','112233','000000') then raise exception 'Elige un PIN de 6 a 12 digitos no predecible';end if;
 if p_hours is null or p_hours not in (0,8,24,48,168) then raise exception 'Duracion invalida';end if;
 insert into bm_private.pos_accounts(workspace_id,alias,role,permissions,pin_hash,expires_at,created_by)
 values(p_workspace,a,p_role,case when p_role='admin' then array['sales','cash','history','prices','inventory','stats']::text[] else p_permissions end,extensions.crypt(p_pin,extensions.gen_salt('bf',12)),case when p_hours=0 then null else now()+make_interval(hours=>p_hours) end,actor);
 return jsonb_build_object('ok',true);
 end if;
 select role into current_role from bm_private.pos_accounts where workspace_id=p_workspace and alias=a for update;
 if not found then raise exception 'Apodo no encontrado';end if;
 if p_action='unlock' then
 update bm_private.pos_accounts set failures=0,locked=false where workspace_id=p_workspace and alias=a;
 elsif p_action='pin' then
 if p_pin is null or p_pin !~ '^[0-9]{6,12}$' or p_pin ~ '^([0-9])\1+$' or p_pin in ('123456','654321','12345678','87654321','123456789','987654321','1234567890','012345','121212','112233','000000') then raise exception 'Elige un PIN de 6 a 12 digitos no predecible';end if;
 update bm_private.pos_accounts set pin_hash=extensions.crypt(p_pin,extensions.gen_salt('bf',12)),failures=0,locked=false where workspace_id=p_workspace and alias=a;
 elsif p_action='permissions' then
 if p_permissions is null or not(p_permissions <@ array['sales','cash','history','prices','inventory','stats']::text[]) then raise exception 'Permisos invalidos';end if;
 if current_role='admin' then raise exception 'El administrador conserva todos los permisos';end if;
 update bm_private.pos_accounts set permissions=p_permissions where workspace_id=p_workspace and alias=a;
 elsif p_action='reactivate' then
 if p_hours is null or p_hours not in (0,8,24,48,168) then raise exception 'Duracion invalida';end if;
 if not exists(select 1 from bm_private.pos_accounts where workspace_id=p_workspace and alias=a and cardinality(permissions)>0) then raise exception 'Asigna al menos un permiso antes de reactivar';end if;
 update bm_private.pos_accounts set active=true,expires_at=case when p_hours=0 then null else now()+make_interval(hours=>p_hours) end where workspace_id=p_workspace and alias=a;
 elsif p_action='revoke' then
 update bm_private.pos_accounts set active=false where workspace_id=p_workspace and alias=a;
 else raise exception 'Accion invalida';end if;
 return jsonb_build_object('ok',true);
end $function$;
