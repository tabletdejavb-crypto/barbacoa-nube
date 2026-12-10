alter table bm_private.pos_accounts add column if not exists starts_at timestamptz;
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
 select coalesce(jsonb_agg(jsonb_build_object('alias',alias,'role',role,'permissions',permissions,'locked',locked,'failures',failures,'active',active,'starts_at',starts_at,'expires_at',expires_at,'expired',expires_at is not null and expires_at<=now(),'status',case when not active then 'revoked' when expires_at is not null and expires_at<=now() then 'expired' when starts_at>now() then 'scheduled' when locked then 'locked' when cardinality(permissions)=0 then 'no_permissions' else 'active' end) order by alias),'[]'::jsonb) into result from bm_private.pos_accounts where workspace_id=p_workspace;return result;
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
 update bm_private.pos_accounts set active=true,starts_at=null,expires_at=case when p_hours=0 then null else now()+make_interval(hours=>p_hours) end where workspace_id=p_workspace and alias=a;
 elsif p_action='revoke' then
 update bm_private.pos_accounts set active=false where workspace_id=p_workspace and alias=a;
 else raise exception 'Accion invalida';end if;
 return jsonb_build_object('ok',true);
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_check_pin(p_workspace uuid, p_alias text, p_pin text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a bm_private.pos_accounts%rowtype;
begin
 select * into a from bm_private.pos_accounts where workspace_id=p_workspace and alias=upper(trim(coalesce(p_alias,''))) for update;
 if not found or not a.active or (a.starts_at is not null and a.starts_at>now()) or (a.expires_at is not null and a.expires_at<=now()) then return jsonb_build_object('status','denied');end if;
 if a.locked then return jsonb_build_object('status','locked');end if;
 if p_pin is null or p_pin !~ '^[0-9]{6,12}$' or extensions.crypt(p_pin,a.pin_hash)<>a.pin_hash then
 update bm_private.pos_accounts set failures=least(failures+1,3),locked=(failures+1>=3) where id=a.id;
 return jsonb_build_object('status',case when a.failures+1>=3 then 'locked' else 'denied' end,'remaining',greatest(0,2-a.failures));
 end if;
 update bm_private.pos_accounts set failures=0 where id=a.id;
 return jsonb_build_object('status','verified','account_id',a.id,'role',a.role,'permissions',a.permissions);
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_access(p_token text, p_action text, p_expected bigint, p_request uuid, p_data jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare a bm_private.pos_accounts%rowtype; s bm_private.pos_state%rowtype; aid uuid; h bytea;
begin
 if p_token is null or p_token !~ '^[0-9a-f]{64}$' then return jsonb_build_object('status','denied');end if;
 h:=extensions.digest(p_token,'sha256');
 select account_id into aid from bm_private.pos_sessions where token_hash=h and not revoked and expires_at>now();
 if not found then return jsonb_build_object('status','denied');end if;
 select * into a from bm_private.pos_accounts where id=aid for update;
 if not found or not a.active or a.locked or (a.starts_at is not null and a.starts_at>now()) or (a.expires_at is not null and a.expires_at<=now()) or cardinality(a.permissions)=0 or not exists(select 1 from bm_private.pos_sessions where token_hash=h and not revoked and expires_at>now()) then return jsonb_build_object('status','denied');end if;
 if p_action='logout' then update bm_private.pos_sessions set revoked=true where token_hash=h;return jsonb_build_object('status','ok');end if;
 select * into strict s from bm_private.pos_state where workspace_id=a.workspace_id for update;
 if p_action='read' then null;
 elsif p_action='claim' then
 if s.revision is distinct from p_expected or (s.writer_id is not null and s.writer_id<>a.id) then return jsonb_build_object('status','conflict');end if;
 update bm_private.pos_state set writer_id=a.id where workspace_id=a.workspace_id returning * into s;
 elsif p_action='release' or p_action='recover' then
 if s.revision is distinct from p_expected or (p_action='release' and s.writer_id is distinct from a.id) or (p_action='recover' and a.role<>'admin') then return jsonb_build_object('status','conflict');end if;
 update bm_private.pos_state set writer_id=null where workspace_id=a.workspace_id returning * into s;
 elsif p_action='save' then
 if s.writer_id is distinct from a.id then return jsonb_build_object('status','conflict');end if;
 if p_request is null or p_expected is null or p_expected<0 then return jsonb_build_object('status','invalid');end if;
 if s.revision=p_expected+1 and s.last_request=p_request then return jsonb_build_object('status','saved','revision',s.revision);end if;
 if s.revision<>p_expected then return jsonb_build_object('status','conflict');end if;
 if (jsonb_typeof(p_data)='object' and jsonb_typeof(p_data->'sales')='array' and jsonb_typeof(p_data->'cashDays')='object' and jsonb_typeof(p_data->'prices')='object' and jsonb_typeof(p_data->'inventory')='object' and octet_length(p_data::text)<=4000000) is not true then return jsonb_build_object('status','invalid');end if;
 update bm_private.pos_state set revision=revision+1,data=p_data,last_request=p_request,updated_at=clock_timestamp() where workspace_id=a.workspace_id returning * into s;
 insert into bm_private.pos_revisions(workspace_id,revision,request_id,account_id,data) values(a.workspace_id,s.revision,p_request,a.id,p_data);
 return jsonb_build_object('status','saved','revision',s.revision);
 else return jsonb_build_object('status','invalid');end if;
 return jsonb_build_object('status','ok','alias',a.alias,'role',a.role,'writer',coalesce(s.writer_id=a.id,false),'writer_alias',(select alias from bm_private.pos_accounts where id=s.writer_id),'revision',s.revision,'data',s.data,'last_request',s.last_request,'updated_at',s.updated_at);
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_session_revoke()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
 if new.pin_hash is distinct from old.pin_hash or new.active is distinct from old.active or new.locked is distinct from old.locked or new.permissions is distinct from old.permissions or new.starts_at is distinct from old.starts_at or new.expires_at is distinct from old.expires_at then
 update bm_private.pos_sessions set revoked=true where account_id=old.id;
 end if;return new;
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_scheduled_login(p_workspace uuid, p_alias text, p_pin text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r jsonb; a bm_private.pos_accounts%rowtype; t text;
begin
 if length(coalesce(p_alias,''))>24 or length(coalesce(p_pin,''))>12 then return jsonb_build_object('status','denied');end if;
 r:=bm_private.pos_check_pin(p_workspace,p_alias,p_pin);
 if r->>'status'<>'verified' then return r;end if;
 select * into strict a from bm_private.pos_accounts where id=(r->>'account_id')::uuid;
 if cardinality(a.permissions)=0 then return jsonb_build_object('status','limited');end if;
 t:=encode(extensions.gen_random_bytes(32),'hex');
 insert into bm_private.pos_sessions(token_hash,account_id,expires_at) values(extensions.digest(t,'sha256'),a.id,least(now()+interval '12 hours',coalesce(a.expires_at,now()+interval '12 hours')));
 return jsonb_build_object('status','ok','token',t,'alias',a.alias,'role',a.role,'permissions',to_jsonb(a.permissions),'session_expires_at',least(now()+interval '12 hours',coalesce(a.expires_at,now()+interval '12 hours')));
end $function$;
CREATE OR REPLACE FUNCTION bm_private.pos_scoped_login(p_workspace uuid, p_alias text, p_pin text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r jsonb; a bm_private.pos_accounts%rowtype; t text;
begin
 if length(coalesce(p_alias,''))>24 or length(coalesce(p_pin,''))>12 then return jsonb_build_object('status','denied');end if;
 r:=bm_private.pos_check_pin(p_workspace,p_alias,p_pin);
 if r->>'status'<>'verified' then return r;end if;
 select * into strict a from bm_private.pos_accounts where id=(r->>'account_id')::uuid;
 if a.starts_at is not null then return jsonb_build_object('status','update_required');end if;
 if cardinality(a.permissions)=0 then return jsonb_build_object('status','limited');end if;
 t:=encode(extensions.gen_random_bytes(32),'hex');
 insert into bm_private.pos_sessions(token_hash,account_id,expires_at) values(extensions.digest(t,'sha256'),a.id,least(now()+interval '12 hours',coalesce(a.expires_at,now()+interval '12 hours')));
 return jsonb_build_object('status','ok','token',t,'alias',a.alias,'role',a.role,'permissions',to_jsonb(a.permissions));
end $function$;
create or replace function bm_private.pos_admin_schedule(p_workspace uuid,p_action text,p_alias text,p_pin text,p_role text,p_permissions text[],p_start timestamptz,p_end timestamptz) returns jsonb language plpgsql security definer set search_path='' as $$
declare actor uuid:=auth.uid(); a text:=upper(trim(coalesce(p_alias,''))); result jsonb;
begin
 if actor is null or not exists(select 1 from public.bm_members where workspace_id=p_workspace and user_id=actor and role='admin' and active and (expires_at is null or expires_at>now())) then raise exception 'No autorizado' using errcode='42501';end if;
 if p_action not in ('create','reactivate') or p_action is null then raise exception 'Accion invalida';end if;
 if (p_start is null)<>(p_end is null) or (p_start is not null and (not isfinite(p_start) or not isfinite(p_end) or p_end<=p_start or p_end<=now() or p_end-p_start>interval '7 days')) then raise exception 'Horario invalido: el fin debe ser posterior al inicio y no estar vencido (maximo 7 dias)';end if;
 -- Same existing validation, PIN and role handling; changes occur within one transaction.
 result:=bm_private.pos_admin(p_workspace,p_action,a,p_pin,p_role,p_permissions,0);
 update bm_private.pos_accounts set starts_at=p_start,expires_at=p_end where workspace_id=p_workspace and alias=a;
 return result;
end $$;
create or replace function public.bm_pos_admin_schedule(p_workspace uuid,p_action text,p_alias text,p_pin text,p_role text,p_permissions text[],p_start timestamptz,p_end timestamptz) returns jsonb language sql set search_path='' as $$select bm_private.pos_admin_schedule(p_workspace,p_action,p_alias,p_pin,p_role,p_permissions,p_start,p_end)$$;
create or replace function public.bm_pos_scheduled_login(p_workspace uuid,p_alias text,p_pin text) returns jsonb language sql set search_path='' as $$select bm_private.pos_scheduled_login(p_workspace,p_alias,p_pin)$$;
revoke all on function public.bm_pos_admin_schedule(uuid,text,text,text,text,text[],timestamptz,timestamptz),bm_private.pos_admin_schedule(uuid,text,text,text,text,text[],timestamptz,timestamptz),public.bm_pos_scheduled_login(uuid,text,text),bm_private.pos_scheduled_login(uuid,text,text) from public,anon,authenticated;
grant execute on function public.bm_pos_admin_schedule(uuid,text,text,text,text,text[],timestamptz,timestamptz),bm_private.pos_admin_schedule(uuid,text,text,text,text,text[],timestamptz,timestamptz) to authenticated;
grant execute on function public.bm_pos_scheduled_login(uuid,text,text),bm_private.pos_scheduled_login(uuid,text,text) to anon,authenticated;

CREATE OR REPLACE FUNCTION bm_private.pos_login(p_workspace uuid, p_alias text, p_pin text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r jsonb; a bm_private.pos_accounts%rowtype; t text;
begin
 if length(coalesce(p_alias,''))>24 or length(coalesce(p_pin,''))>12 then return jsonb_build_object('status','denied');end if;
 r:=bm_private.pos_check_pin(p_workspace,p_alias,p_pin);
 if r->>'status'<>'verified' then return r;end if;
 select * into strict a from bm_private.pos_accounts where id=(r->>'account_id')::uuid;
 if a.starts_at is not null then return jsonb_build_object('status','update_required');end if;
 if not(a.permissions @> array['sales','cash','history','prices','inventory','stats']::text[]) then return jsonb_build_object('status','limited');end if;
 t:=encode(extensions.gen_random_bytes(32),'hex');
 insert into bm_private.pos_sessions(token_hash,account_id,expires_at) values(extensions.digest(t,'sha256'),a.id,least(now()+interval '12 hours',coalesce(a.expires_at,now()+interval '12 hours')));
 return jsonb_build_object('status','ok','token',t,'alias',a.alias,'role',a.role);
end $function$;
