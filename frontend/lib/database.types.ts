export type Json =
  | string
  | number
  | boolean
  | null
  | { [key: string]: Json | undefined }
  | Json[];

export type Database = {
  public: {
    Tables: {
      access_logs: {
        Row: {
          created_at: string;
          detail: string | null;
          event: string;
          id: string;
          ip_address: string | null;
          run_id: string | null;
          tenant_id: string;
          user_agent: string | null;
          user_id: string;
        };
        ComputedFields: never;
        Insert: {
          created_at?: string;
          detail?: string | null;
          event: string;
          id?: string;
          ip_address?: string | null;
          run_id?: string | null;
          tenant_id: string;
          user_agent?: string | null;
          user_id: string;
        };
        Update: {
          created_at?: string;
          detail?: string | null;
          event?: string;
          id?: string;
          ip_address?: string | null;
          run_id?: string | null;
          tenant_id?: string;
          user_agent?: string | null;
          user_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "access_logs_run_fk";
            columns: ["run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "access_logs_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "access_logs_user_fk";
            columns: ["user_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      access_review_items: {
        Row: {
          decided_at: string | null;
          decided_by: string | null;
          decision: string | null;
          email: string;
          id: string;
          inactive: boolean;
          last_login_at: string | null;
          name: string;
          new_role: Database["public"]["Enums"]["user_role"] | null;
          reason: string | null;
          registered_at: string;
          review_id: string;
          role: Database["public"]["Enums"]["user_role"];
          tenant_id: string;
          user_id: string;
          user_status: Database["public"]["Enums"]["user_status"];
        };
        ComputedFields: never;
        Insert: {
          decided_at?: string | null;
          decided_by?: string | null;
          decision?: string | null;
          email: string;
          id?: string;
          inactive: boolean;
          last_login_at?: string | null;
          name: string;
          new_role?: Database["public"]["Enums"]["user_role"] | null;
          reason?: string | null;
          registered_at: string;
          review_id: string;
          role: Database["public"]["Enums"]["user_role"];
          tenant_id: string;
          user_id: string;
          user_status: Database["public"]["Enums"]["user_status"];
        };
        Update: {
          decided_at?: string | null;
          decided_by?: string | null;
          decision?: string | null;
          email?: string;
          id?: string;
          inactive?: boolean;
          last_login_at?: string | null;
          name?: string;
          new_role?: Database["public"]["Enums"]["user_role"] | null;
          reason?: string | null;
          registered_at?: string;
          review_id?: string;
          role?: Database["public"]["Enums"]["user_role"];
          tenant_id?: string;
          user_id?: string;
          user_status?: Database["public"]["Enums"]["user_status"];
        };
        Relationships: [
          {
            foreignKeyName: "access_review_items_decider_fk";
            columns: ["decided_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "access_review_items_review_fk";
            columns: ["review_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "access_reviews";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "access_review_items_user_fk";
            columns: ["user_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      access_reviews: {
        Row: {
          completed_at: string | null;
          completed_by: string | null;
          completion_note: string | null;
          id: string;
          period_start: string;
          started_at: string;
          started_by: string | null;
          status: string;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          completed_at?: string | null;
          completed_by?: string | null;
          completion_note?: string | null;
          id?: string;
          period_start: string;
          started_at?: string;
          started_by?: string | null;
          status?: string;
          tenant_id: string;
        };
        Update: {
          completed_at?: string | null;
          completed_by?: string | null;
          completion_note?: string | null;
          id?: string;
          period_start?: string;
          started_at?: string;
          started_by?: string | null;
          status?: string;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "access_reviews_completer_fk";
            columns: ["completed_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "access_reviews_starter_fk";
            columns: ["started_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "access_reviews_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      assessment_bundle_runs: {
        Row: {
          added_at: string;
          bundle_id: string;
          run_id: string;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          added_at?: string;
          bundle_id: string;
          run_id: string;
          tenant_id: string;
        };
        Update: {
          added_at?: string;
          bundle_id?: string;
          run_id?: string;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "assessment_bundle_runs_bundle_fk";
            columns: ["bundle_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_bundles";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "assessment_bundle_runs_run_fk";
            columns: ["run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      assessment_bundles: {
        Row: {
          created_at: string;
          created_by: string | null;
          id: string;
          period_end: string;
          period_start: string;
          tenant_id: string;
          title: string;
          updated_at: string;
        };
        ComputedFields: never;
        Insert: {
          created_at?: string;
          created_by?: string | null;
          id?: string;
          period_end: string;
          period_start: string;
          tenant_id: string;
          title: string;
          updated_at?: string;
        };
        Update: {
          created_at?: string;
          created_by?: string | null;
          id?: string;
          period_end?: string;
          period_start?: string;
          tenant_id?: string;
          title?: string;
          updated_at?: string;
        };
        Relationships: [
          {
            foreignKeyName: "assessment_bundles_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      assessment_consultant_reviews: {
        Row: {
          assessment_run_id: string;
          created_at: string;
          review_note: string | null;
          review_status: string;
          reviewed_at: string | null;
          reviewer_user_id: string | null;
          tenant_id: string;
          updated_at: string;
        };
        ComputedFields: never;
        Insert: {
          assessment_run_id: string;
          created_at?: string;
          review_note?: string | null;
          review_status?: string;
          reviewed_at?: string | null;
          reviewer_user_id?: string | null;
          tenant_id: string;
          updated_at?: string;
        };
        Update: {
          assessment_run_id?: string;
          created_at?: string;
          review_note?: string | null;
          review_status?: string;
          reviewed_at?: string | null;
          reviewer_user_id?: string | null;
          tenant_id?: string;
          updated_at?: string;
        };
        Relationships: [
          {
            foreignKeyName: "assessment_consultant_reviews_reviewer_fk";
            columns: ["reviewer_user_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "assessment_consultant_reviews_run_fk";
            columns: ["assessment_run_id", "tenant_id"];
            isOneToOne: true;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "assessment_consultant_reviews_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      assessment_runs: {
        Row: {
          completed_at: string | null;
          created_at: string;
          deleted_at: string | null;
          deleted_by: string | null;
          id: string;
          kind: string;
          raw_archive_sha256: string | null;
          raw_logs_purged_at: string | null;
          started_at: string | null;
          status: Database["public"]["Enums"]["assessment_status"];
          tenant_id: string;
          title: string;
          total_assets: number;
          updated_at: string;
          vulnerable_items_count: number;
        };
        ComputedFields: never;
        Insert: {
          completed_at?: string | null;
          created_at?: string;
          deleted_at?: string | null;
          deleted_by?: string | null;
          id?: string;
          kind?: string;
          raw_archive_sha256?: string | null;
          raw_logs_purged_at?: string | null;
          started_at?: string | null;
          status?: Database["public"]["Enums"]["assessment_status"];
          tenant_id: string;
          title: string;
          total_assets?: number;
          updated_at?: string;
          vulnerable_items_count?: number;
        };
        Update: {
          completed_at?: string | null;
          created_at?: string;
          deleted_at?: string | null;
          deleted_by?: string | null;
          id?: string;
          kind?: string;
          raw_archive_sha256?: string | null;
          raw_logs_purged_at?: string | null;
          started_at?: string | null;
          status?: Database["public"]["Enums"]["assessment_status"];
          tenant_id?: string;
          title?: string;
          total_assets?: number;
          updated_at?: string;
          vulnerable_items_count?: number;
        };
        Relationships: [
          {
            foreignKeyName: "assessment_runs_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      assessment_schedule_policies: {
        Row: {
          high_min_importance: number;
          high_months: number;
          low_max_importance: number;
          low_months: number;
          medium_months: number;
          tenant_id: string;
          updated_at: string;
          updated_by: string | null;
        };
        ComputedFields: never;
        Insert: {
          high_min_importance?: number;
          high_months?: number;
          low_max_importance?: number;
          low_months?: number;
          medium_months?: number;
          tenant_id: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Update: {
          high_min_importance?: number;
          high_months?: number;
          low_max_importance?: number;
          low_months?: number;
          medium_months?: number;
          tenant_id?: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Relationships: [
          {
            foreignKeyName: "assessment_schedule_policies_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: true;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "schedule_policy_updater_fk";
            columns: ["updated_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      asset_contacts: {
        Row: {
          asset_id: string;
          manager_name: string | null;
          staff_name: string | null;
          tenant_id: string;
          updated_at: string;
          user_name: string | null;
          user_title: string | null;
        };
        ComputedFields: never;
        Insert: {
          asset_id: string;
          manager_name?: string | null;
          staff_name?: string | null;
          tenant_id: string;
          updated_at?: string;
          user_name?: string | null;
          user_title?: string | null;
        };
        Update: {
          asset_id?: string;
          manager_name?: string | null;
          staff_name?: string | null;
          tenant_id?: string;
          updated_at?: string;
          user_name?: string | null;
          user_title?: string | null;
        };
        Relationships: [
          {
            foreignKeyName: "asset_contacts_asset_fk";
            columns: ["asset_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assets";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      asset_merges: {
        Row: {
          created_at: string;
          id: string;
          logs_moved: number;
          merged_by: string | null;
          results_moved: number;
          source_hostname: string;
          source_os_type: Database["public"]["Enums"]["os_family"];
          target_asset_id: string | null;
          target_hostname: string;
          tasks_merged: number;
          tasks_moved: number;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          created_at?: string;
          id?: string;
          logs_moved: number;
          merged_by?: string | null;
          results_moved: number;
          source_hostname: string;
          source_os_type: Database["public"]["Enums"]["os_family"];
          target_asset_id?: string | null;
          target_hostname: string;
          tasks_merged: number;
          tasks_moved: number;
          tenant_id: string;
        };
        Update: {
          created_at?: string;
          id?: string;
          logs_moved?: number;
          merged_by?: string | null;
          results_moved?: number;
          source_hostname?: string;
          source_os_type?: Database["public"]["Enums"]["os_family"];
          target_asset_id?: string | null;
          target_hostname?: string;
          tasks_merged?: number;
          tasks_moved?: number;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "asset_merges_merged_by_fkey";
            columns: ["merged_by"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "asset_merges_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      asset_register_imports: {
        Row: {
          created_at: string;
          file_name: string;
          id: string;
          imported_by: string | null;
          inserted: number;
          kind: string;
          os_type: Database["public"]["Enums"]["os_family"] | null;
          sheet_name: string;
          skipped: number;
          tenant_id: string;
          unchanged: number;
          updated: number;
        };
        ComputedFields: never;
        Insert: {
          created_at?: string;
          file_name: string;
          id?: string;
          imported_by?: string | null;
          inserted: number;
          kind?: string;
          os_type?: Database["public"]["Enums"]["os_family"] | null;
          sheet_name: string;
          skipped: number;
          tenant_id: string;
          unchanged: number;
          updated: number;
        };
        Update: {
          created_at?: string;
          file_name?: string;
          id?: string;
          imported_by?: string | null;
          inserted?: number;
          kind?: string;
          os_type?: Database["public"]["Enums"]["os_family"] | null;
          sheet_name?: string;
          skipped?: number;
          tenant_id?: string;
          unchanged?: number;
          updated?: number;
        };
        Relationships: [
          {
            foreignKeyName: "asset_register_imports_imported_by_fkey";
            columns: ["imported_by"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "asset_register_imports_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      assets: {
        Row: {
          asset_display_name: string;
          asset_no: string | null;
          availability_score: number;
          confidentiality_score: number;
          created_at: string;
          department: string | null;
          environment: string;
          hostname: string;
          id: string;
          integrity_score: number;
          ip_address: string | null;
          label: string | null;
          last_assessed_at: string | null;
          location: string | null;
          managing_department: string | null;
          os_type: Database["public"]["Enums"]["os_family"];
          os_version: string | null;
          purpose: string | null;
          registered_at: string | null;
          schedule_excluded: boolean;
          schedule_interval_months: number | null;
          security_grade: string | null;
          tags: string[];
          tenant_id: string;
          updated_at: string;
        };
        ComputedFields: never;
        Insert: {
          asset_no?: string | null;
          availability_score?: number;
          confidentiality_score?: number;
          created_at?: string;
          department?: string | null;
          environment?: string;
          hostname: string;
          id?: string;
          integrity_score?: number;
          ip_address?: string | null;
          label?: string | null;
          last_assessed_at?: string | null;
          location?: string | null;
          managing_department?: string | null;
          os_type: Database["public"]["Enums"]["os_family"];
          os_version?: string | null;
          purpose?: string | null;
          registered_at?: string | null;
          schedule_excluded?: boolean;
          schedule_interval_months?: number | null;
          security_grade?: string | null;
          tags?: string[];
          tenant_id: string;
          updated_at?: string;
        };
        Update: {
          asset_no?: string | null;
          availability_score?: number;
          confidentiality_score?: number;
          created_at?: string;
          department?: string | null;
          environment?: string;
          hostname?: string;
          id?: string;
          integrity_score?: number;
          ip_address?: string | null;
          label?: string | null;
          last_assessed_at?: string | null;
          location?: string | null;
          managing_department?: string | null;
          os_type?: Database["public"]["Enums"]["os_family"];
          os_version?: string | null;
          purpose?: string | null;
          registered_at?: string | null;
          schedule_excluded?: boolean;
          schedule_interval_months?: number | null;
          security_grade?: string | null;
          tags?: string[];
          tenant_id?: string;
          updated_at?: string;
        };
        Relationships: [
          {
            foreignKeyName: "assets_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      authorized_messengers: {
        Row: {
          created_at: string;
          created_by: string | null;
          id: string;
          match_key: string;
          name: string;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          created_at?: string;
          created_by?: string | null;
          id?: string;
          match_key: string;
          name: string;
          tenant_id: string;
        };
        Update: {
          created_at?: string;
          created_by?: string | null;
          id?: string;
          match_key?: string;
          name?: string;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "authorized_messengers_created_by_fkey";
            columns: ["created_by"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "authorized_messengers_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      bundle_generated_reports: {
        Row: {
          bundle_id: string;
          created_at: string;
          expires_at: string;
          file_size_bytes: number;
          format: Database["public"]["Enums"]["report_format"];
          id: string;
          report_type: Database["public"]["Enums"]["report_type"];
          storage_path: string;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          bundle_id: string;
          created_at?: string;
          expires_at: string;
          file_size_bytes: number;
          format: Database["public"]["Enums"]["report_format"];
          id?: string;
          report_type: Database["public"]["Enums"]["report_type"];
          storage_path: string;
          tenant_id: string;
        };
        Update: {
          bundle_id?: string;
          created_at?: string;
          expires_at?: string;
          file_size_bytes?: number;
          format?: Database["public"]["Enums"]["report_format"];
          id?: string;
          report_type?: Database["public"]["Enums"]["report_type"];
          storage_path?: string;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "bundle_generated_reports_bundle_fk";
            columns: ["bundle_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_bundles";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      bundle_report_jobs: {
        Row: {
          bundle_id: string;
          completed_at: string | null;
          current_step: string;
          error_message: string | null;
          progress_percentage: number;
          requested_at: string;
          requested_by: string | null;
          started_at: string | null;
          status: Database["public"]["Enums"]["report_job_status"];
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          bundle_id: string;
          completed_at?: string | null;
          current_step?: string;
          error_message?: string | null;
          progress_percentage?: number;
          requested_at?: string;
          requested_by?: string | null;
          started_at?: string | null;
          status?: Database["public"]["Enums"]["report_job_status"];
          tenant_id: string;
        };
        Update: {
          bundle_id?: string;
          completed_at?: string | null;
          current_step?: string;
          error_message?: string | null;
          progress_percentage?: number;
          requested_at?: string;
          requested_by?: string | null;
          started_at?: string | null;
          status?: Database["public"]["Enums"]["report_job_status"];
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "bundle_report_jobs_bundle_fk";
            columns: ["bundle_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_bundles";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      compliance_guidelines: {
        Row: {
          category: Database["public"]["Enums"]["compliance_category"];
          created_at: string;
          good_condition: string;
          item_code: string;
          name: string;
          ref_code: string | null;
          remediation_guide: string;
          risk_level: Database["public"]["Enums"]["compliance_risk_level"];
          standard_criteria: string;
          updated_at: string;
          vulnerable_condition: string;
        };
        ComputedFields: never;
        Insert: {
          category: Database["public"]["Enums"]["compliance_category"];
          created_at?: string;
          good_condition: string;
          item_code: string;
          name: string;
          ref_code?: string | null;
          remediation_guide: string;
          risk_level: Database["public"]["Enums"]["compliance_risk_level"];
          standard_criteria: string;
          updated_at?: string;
          vulnerable_condition: string;
        };
        Update: {
          category?: Database["public"]["Enums"]["compliance_category"];
          created_at?: string;
          good_condition?: string;
          item_code?: string;
          name?: string;
          ref_code?: string | null;
          remediation_guide?: string;
          risk_level?: Database["public"]["Enums"]["compliance_risk_level"];
          standard_criteria?: string;
          updated_at?: string;
          vulnerable_condition?: string;
        };
        Relationships: [];
      };
      diagnostic_logs: {
        Row: {
          assessment_run_id: string;
          asset_id: string | null;
          created_at: string;
          error_details: Json | null;
          file_name: string;
          file_size_bytes: number;
          id: string;
          parse_status: Database["public"]["Enums"]["parsing_status"];
          processed_at: string | null;
          quarantined_error_lines: number;
          script_version: string | null;
          storage_path: string | null;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          assessment_run_id: string;
          asset_id?: string | null;
          created_at?: string;
          error_details?: Json | null;
          file_name: string;
          file_size_bytes: number;
          id?: string;
          parse_status?: Database["public"]["Enums"]["parsing_status"];
          processed_at?: string | null;
          quarantined_error_lines?: number;
          script_version?: string | null;
          storage_path?: string | null;
          tenant_id: string;
        };
        Update: {
          assessment_run_id?: string;
          asset_id?: string | null;
          created_at?: string;
          error_details?: Json | null;
          file_name?: string;
          file_size_bytes?: number;
          id?: string;
          parse_status?: Database["public"]["Enums"]["parsing_status"];
          processed_at?: string | null;
          quarantined_error_lines?: number;
          script_version?: string | null;
          storage_path?: string | null;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "diagnostic_logs_asset_fk";
            columns: ["asset_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assets";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "diagnostic_logs_run_fk";
            columns: ["assessment_run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "diagnostic_logs_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      generated_reports: {
        Row: {
          assessment_run_id: string;
          created_at: string;
          expires_at: string;
          file_size_bytes: number;
          format: Database["public"]["Enums"]["report_format"];
          id: string;
          report_type: Database["public"]["Enums"]["report_type"];
          storage_path: string;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          assessment_run_id: string;
          created_at?: string;
          expires_at: string;
          file_size_bytes: number;
          format: Database["public"]["Enums"]["report_format"];
          id?: string;
          report_type: Database["public"]["Enums"]["report_type"];
          storage_path: string;
          tenant_id: string;
        };
        Update: {
          assessment_run_id?: string;
          created_at?: string;
          expires_at?: string;
          file_size_bytes?: number;
          format?: Database["public"]["Enums"]["report_format"];
          id?: string;
          report_type?: Database["public"]["Enums"]["report_type"];
          storage_path?: string;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "generated_reports_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "reports_run_fk";
            columns: ["assessment_run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      inspection_item_results: {
        Row: {
          assessment_run_id: string;
          asset_id: string;
          auto_status: Database["public"]["Enums"]["item_status"];
          calculated_risk_score: number;
          created_at: string;
          final_status: Database["public"]["Enums"]["item_status"];
          id: string;
          item_code: string;
          judged_at: string | null;
          judged_by: string | null;
          raw_log_end_line: number | null;
          raw_log_start_line: number | null;
          stdout_snippet: string | null;
          tenant_id: string;
          updated_at: string;
        };
        ComputedFields: never;
        Insert: {
          assessment_run_id: string;
          asset_id: string;
          auto_status: Database["public"]["Enums"]["item_status"];
          calculated_risk_score?: number;
          created_at?: string;
          final_status: Database["public"]["Enums"]["item_status"];
          id?: string;
          item_code: string;
          judged_at?: string | null;
          judged_by?: string | null;
          raw_log_end_line?: number | null;
          raw_log_start_line?: number | null;
          stdout_snippet?: string | null;
          tenant_id: string;
          updated_at?: string;
        };
        Update: {
          assessment_run_id?: string;
          asset_id?: string;
          auto_status?: Database["public"]["Enums"]["item_status"];
          calculated_risk_score?: number;
          created_at?: string;
          final_status?: Database["public"]["Enums"]["item_status"];
          id?: string;
          item_code?: string;
          judged_at?: string | null;
          judged_by?: string | null;
          raw_log_end_line?: number | null;
          raw_log_start_line?: number | null;
          stdout_snippet?: string | null;
          tenant_id?: string;
          updated_at?: string;
        };
        Relationships: [
          {
            foreignKeyName: "inspection_item_results_item_code_fkey";
            columns: ["item_code"];
            isOneToOne: false;
            referencedRelation: "compliance_guidelines";
            referencedColumns: ["item_code"];
          },
          {
            foreignKeyName: "inspection_item_results_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "results_asset_fk";
            columns: ["asset_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assets";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "results_run_fk";
            columns: ["assessment_run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      invitations: {
        Row: {
          created_at: string;
          expires_at: string;
          id: string;
          tenant_id: string;
          token_hash: string;
          used_at: string | null;
          user_id: string;
        };
        ComputedFields: never;
        Insert: {
          created_at?: string;
          expires_at: string;
          id?: string;
          tenant_id: string;
          token_hash: string;
          used_at?: string | null;
          user_id: string;
        };
        Update: {
          created_at?: string;
          expires_at?: string;
          id?: string;
          tenant_id?: string;
          token_hash?: string;
          used_at?: string | null;
          user_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "invitations_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "invitations_user_fk";
            columns: ["user_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      isms_controls: {
        Row: {
          code: string;
          description: string;
          domain: string;
          name: string;
          sort_order: number;
        };
        ComputedFields: never;
        Insert: {
          code: string;
          description: string;
          domain: string;
          name: string;
          sort_order: number;
        };
        Update: {
          code?: string;
          description?: string;
          domain?: string;
          name?: string;
          sort_order?: number;
        };
        Relationships: [];
      };
      isms_default_mappings: {
        Row: {
          control_code: string;
          item_code: string;
        };
        ComputedFields: never;
        Insert: {
          control_code: string;
          item_code: string;
        };
        Update: {
          control_code?: string;
          item_code?: string;
        };
        Relationships: [
          {
            foreignKeyName: "isms_default_mappings_control_code_fkey";
            columns: ["control_code"];
            isOneToOne: false;
            referencedRelation: "isms_controls";
            referencedColumns: ["code"];
          },
          {
            foreignKeyName: "isms_default_mappings_item_code_fkey";
            columns: ["item_code"];
            isOneToOne: false;
            referencedRelation: "compliance_guidelines";
            referencedColumns: ["item_code"];
          },
        ];
      };
      config_change_logs: {
        Row: {
          action: string;
          actor_user_id: string;
          after_value: Json | null;
          before_value: Json | null;
          created_at: string;
          id: string;
          target: string;
          target_id: string | null;
          target_label: string;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          action: string;
          actor_user_id: string;
          after_value?: Json | null;
          before_value?: Json | null;
          created_at?: string;
          id?: string;
          target: string;
          target_id?: string | null;
          target_label?: string;
          tenant_id: string;
        };
        Update: {
          action?: string;
          actor_user_id?: string;
          after_value?: Json | null;
          before_value?: Json | null;
          created_at?: string;
          id?: string;
          target?: string;
          target_id?: string | null;
          target_label?: string;
          tenant_id?: string;
        };
        Relationships: [];
      };
      isms_mapping_events: {
        Row: {
          after_codes: string[];
          before_codes: string[];
          changed_by: string;
          created_at: string;
          id: string;
          is_default: boolean;
          item_code: string;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          after_codes: string[];
          before_codes: string[];
          changed_by: string;
          created_at?: string;
          id?: string;
          is_default: boolean;
          item_code: string;
          tenant_id: string;
        };
        Update: {
          after_codes?: string[];
          before_codes?: string[];
          changed_by?: string;
          created_at?: string;
          id?: string;
          is_default?: boolean;
          item_code?: string;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "isms_mapping_events_item_code_fkey";
            columns: ["item_code"];
            isOneToOne: false;
            referencedRelation: "compliance_guidelines";
            referencedColumns: ["item_code"];
          },
          {
            foreignKeyName: "isms_mapping_events_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "isms_mapping_events_user_fk";
            columns: ["changed_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      isms_tenant_mappings: {
        Row: {
          control_codes: string[];
          item_code: string;
          tenant_id: string;
          updated_at: string;
          updated_by: string | null;
        };
        ComputedFields: never;
        Insert: {
          control_codes: string[];
          item_code: string;
          tenant_id: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Update: {
          control_codes?: string[];
          item_code?: string;
          tenant_id?: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Relationships: [
          {
            foreignKeyName: "isms_tenant_mappings_item_code_fkey";
            columns: ["item_code"];
            isOneToOne: false;
            referencedRelation: "compliance_guidelines";
            referencedColumns: ["item_code"];
          },
          {
            foreignKeyName: "isms_tenant_mappings_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "isms_tenant_mappings_user_fk";
            columns: ["updated_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      override_audit_logs: {
        Row: {
          actor_user_id: string;
          created_at: string;
          id: string;
          inspection_item_result_id: string;
          new_status: Database["public"]["Enums"]["item_status"];
          override_reason: string;
          previous_status: Database["public"]["Enums"]["item_status"];
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          actor_user_id: string;
          created_at?: string;
          id?: string;
          inspection_item_result_id: string;
          new_status: Database["public"]["Enums"]["item_status"];
          override_reason: string;
          previous_status: Database["public"]["Enums"]["item_status"];
          tenant_id: string;
        };
        Update: {
          actor_user_id?: string;
          created_at?: string;
          id?: string;
          inspection_item_result_id?: string;
          new_status?: Database["public"]["Enums"]["item_status"];
          override_reason?: string;
          previous_status?: Database["public"]["Enums"]["item_status"];
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "audit_actor_fk";
            columns: ["actor_user_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "audit_result_fk";
            columns: ["inspection_item_result_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "inspection_item_results";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "override_audit_logs_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      purge_audit_logs: {
        Row: {
          actor_user_id: string | null;
          assessment_run_id: string;
          created_at: string;
          id: string;
          purged_log_count: number;
          purged_reports: boolean;
          tenant_id: string;
          trigger: string;
        };
        ComputedFields: never;
        Insert: {
          actor_user_id?: string | null;
          assessment_run_id: string;
          created_at?: string;
          id?: string;
          purged_log_count: number;
          purged_reports?: boolean;
          tenant_id: string;
          trigger?: string;
        };
        Update: {
          actor_user_id?: string | null;
          assessment_run_id?: string;
          created_at?: string;
          id?: string;
          purged_log_count?: number;
          purged_reports?: boolean;
          tenant_id?: string;
          trigger?: string;
        };
        Relationships: [
          {
            foreignKeyName: "purge_audit_actor_fk";
            columns: ["actor_user_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "purge_audit_logs_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "purge_audit_run_fk";
            columns: ["assessment_run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      llm_settings: {
        Row: {
          commercial_model: string;
          daily_limit: number;
          isolated_endpoint: string | null;
          isolated_model: string | null;
          mode: string;
          send_evidence: boolean;
          tenant_id: string;
          updated_at: string;
          updated_by: string | null;
        };
        ComputedFields: never;
        Insert: {
          commercial_model?: string;
          daily_limit?: number;
          isolated_endpoint?: string | null;
          isolated_model?: string | null;
          mode?: string;
          send_evidence?: boolean;
          tenant_id: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Update: {
          commercial_model?: string;
          daily_limit?: number;
          isolated_endpoint?: string | null;
          isolated_model?: string | null;
          mode?: string;
          send_evidence?: boolean;
          tenant_id?: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Relationships: [
          {
            foreignKeyName: "llm_settings_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: true;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      remediation_events: {
        Row: {
          actor_user_id: string | null;
          created_at: string;
          detail: string | null;
          event: string;
          from_status: Database["public"]["Enums"]["remediation_status"] | null;
          id: string;
          run_id: string | null;
          task_id: string;
          tenant_id: string;
          to_status: Database["public"]["Enums"]["remediation_status"] | null;
        };
        ComputedFields: never;
        Insert: {
          actor_user_id?: string | null;
          created_at?: string;
          detail?: string | null;
          event: string;
          from_status?:
            Database["public"]["Enums"]["remediation_status"] | null;
          id?: string;
          run_id?: string | null;
          task_id: string;
          tenant_id: string;
          to_status?: Database["public"]["Enums"]["remediation_status"] | null;
        };
        Update: {
          actor_user_id?: string | null;
          created_at?: string;
          detail?: string | null;
          event?: string;
          from_status?:
            Database["public"]["Enums"]["remediation_status"] | null;
          id?: string;
          run_id?: string | null;
          task_id?: string;
          tenant_id?: string;
          to_status?: Database["public"]["Enums"]["remediation_status"] | null;
        };
        Relationships: [
          {
            foreignKeyName: "remediation_events_actor_fk";
            columns: ["actor_user_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_events_task_fk";
            columns: ["task_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "remediation_tasks";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_events_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      remediation_evidence: {
        Row: {
          content_type: string | null;
          created_at: string;
          file_name: string | null;
          id: string;
          note: string | null;
          sha256: string | null;
          size_bytes: number | null;
          storage_path: string | null;
          task_id: string;
          tenant_id: string;
          uploaded_by: string;
          void_reason: string | null;
          voided_at: string | null;
          voided_by: string | null;
        };
        ComputedFields: never;
        Insert: {
          content_type?: string | null;
          created_at?: string;
          file_name?: string | null;
          id?: string;
          note?: string | null;
          sha256?: string | null;
          size_bytes?: number | null;
          storage_path?: string | null;
          task_id: string;
          tenant_id: string;
          uploaded_by: string;
          void_reason?: string | null;
          voided_at?: string | null;
          voided_by?: string | null;
        };
        Update: {
          content_type?: string | null;
          created_at?: string;
          file_name?: string | null;
          id?: string;
          note?: string | null;
          sha256?: string | null;
          size_bytes?: number | null;
          storage_path?: string | null;
          task_id?: string;
          tenant_id?: string;
          uploaded_by?: string;
          void_reason?: string | null;
          voided_at?: string | null;
          voided_by?: string | null;
        };
        Relationships: [
          {
            foreignKeyName: "remediation_evidence_task_fk";
            columns: ["task_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "remediation_tasks";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_evidence_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "remediation_evidence_uploader_fk";
            columns: ["uploaded_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_evidence_voider_fk";
            columns: ["voided_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      remediation_report_jobs: {
        Row: {
          completed_at: string | null;
          docx_bytes: number | null;
          docx_path: string | null;
          error_message: string | null;
          expires_at: string | null;
          id: string;
          pdf_bytes: number | null;
          pdf_path: string | null;
          period_start: string;
          requested_at: string;
          requested_by: string | null;
          started_at: string | null;
          status: Database["public"]["Enums"]["report_job_status"];
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          completed_at?: string | null;
          docx_bytes?: number | null;
          docx_path?: string | null;
          error_message?: string | null;
          expires_at?: string | null;
          id?: string;
          pdf_bytes?: number | null;
          pdf_path?: string | null;
          period_start: string;
          requested_at?: string;
          requested_by?: string | null;
          started_at?: string | null;
          status?: Database["public"]["Enums"]["report_job_status"];
          tenant_id: string;
        };
        Update: {
          completed_at?: string | null;
          docx_bytes?: number | null;
          docx_path?: string | null;
          error_message?: string | null;
          expires_at?: string | null;
          id?: string;
          pdf_bytes?: number | null;
          pdf_path?: string | null;
          period_start?: string;
          requested_at?: string;
          requested_by?: string | null;
          started_at?: string | null;
          status?: Database["public"]["Enums"]["report_job_status"];
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "remediation_report_jobs_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "remediation_report_requester_fk";
            columns: ["requested_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      remediation_risk_requests: {
        Row: {
          compensating_control: string;
          decided_at: string | null;
          decided_by: string | null;
          decision_note: string | null;
          expires_on: string;
          id: string;
          reason: string;
          requested_at: string;
          requested_by: string;
          self_approved: boolean;
          status: string;
          task_id: string;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          compensating_control: string;
          decided_at?: string | null;
          decided_by?: string | null;
          decision_note?: string | null;
          expires_on: string;
          id?: string;
          reason: string;
          requested_at?: string;
          requested_by: string;
          self_approved?: boolean;
          status?: string;
          task_id: string;
          tenant_id: string;
        };
        Update: {
          compensating_control?: string;
          decided_at?: string | null;
          decided_by?: string | null;
          decision_note?: string | null;
          expires_on?: string;
          id?: string;
          reason?: string;
          requested_at?: string;
          requested_by?: string;
          self_approved?: boolean;
          status?: string;
          task_id?: string;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "remediation_risk_requests_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "risk_requests_decider_fk";
            columns: ["decided_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "risk_requests_requester_fk";
            columns: ["requested_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "risk_requests_task_fk";
            columns: ["task_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "remediation_tasks";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      remediation_summaries: {
        Row: {
          completed_at: string | null;
          error_message: string | null;
          id: string;
          input_tokens: number | null;
          inspection_item_result_id: string;
          masked: boolean | null;
          model: string | null;
          output_tokens: number | null;
          prompt_sha256: string | null;
          provider: string | null;
          requested_at: string;
          requested_by: string | null;
          started_at: string | null;
          status: string;
          summary: string | null;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          completed_at?: string | null;
          error_message?: string | null;
          id?: string;
          input_tokens?: number | null;
          inspection_item_result_id: string;
          masked?: boolean | null;
          model?: string | null;
          output_tokens?: number | null;
          prompt_sha256?: string | null;
          provider?: string | null;
          requested_at?: string;
          requested_by?: string | null;
          started_at?: string | null;
          status?: string;
          summary?: string | null;
          tenant_id: string;
        };
        Update: {
          completed_at?: string | null;
          error_message?: string | null;
          id?: string;
          input_tokens?: number | null;
          inspection_item_result_id?: string;
          masked?: boolean | null;
          model?: string | null;
          output_tokens?: number | null;
          prompt_sha256?: string | null;
          provider?: string | null;
          requested_at?: string;
          requested_by?: string | null;
          started_at?: string | null;
          status?: string;
          summary?: string | null;
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "remediation_summaries_result_fk";
            columns: ["inspection_item_result_id", "tenant_id"];
            isOneToOne: true;
            referencedRelation: "inspection_item_results";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      remediation_tasks: {
        Row: {
          accepted_at: string | null;
          accepted_by: string | null;
          accepted_reason: string | null;
          asset_id: string;
          assignee_user_id: string | null;
          created_at: string;
          due_date: string;
          due_soon_notified_for: string | null;
          first_run_id: string;
          id: string;
          item_code: string;
          latest_run_created_at: string;
          latest_run_id: string;
          merged_into_task_id: string | null;
          note: string | null;
          overdue_notified_at: string | null;
          risk_category: string;
          risk_expires_on: string | null;
          risk_expiry_notified_for: string | null;
          risk_score: number;
          status: Database["public"]["Enums"]["remediation_status"];
          tenant_id: string;
          updated_at: string;
          verified_at: string | null;
          verified_run_id: string | null;
        };
        ComputedFields: never;
        Insert: {
          accepted_at?: string | null;
          accepted_by?: string | null;
          accepted_reason?: string | null;
          asset_id: string;
          assignee_user_id?: string | null;
          created_at?: string;
          due_date: string;
          due_soon_notified_for?: string | null;
          first_run_id: string;
          id?: string;
          item_code: string;
          latest_run_created_at: string;
          latest_run_id: string;
          merged_into_task_id?: string | null;
          note?: string | null;
          overdue_notified_at?: string | null;
          risk_category: string;
          risk_expires_on?: string | null;
          risk_expiry_notified_for?: string | null;
          risk_score?: number;
          status?: Database["public"]["Enums"]["remediation_status"];
          tenant_id: string;
          updated_at?: string;
          verified_at?: string | null;
          verified_run_id?: string | null;
        };
        Update: {
          accepted_at?: string | null;
          accepted_by?: string | null;
          accepted_reason?: string | null;
          asset_id?: string;
          assignee_user_id?: string | null;
          created_at?: string;
          due_date?: string;
          due_soon_notified_for?: string | null;
          first_run_id?: string;
          id?: string;
          item_code?: string;
          latest_run_created_at?: string;
          latest_run_id?: string;
          merged_into_task_id?: string | null;
          note?: string | null;
          overdue_notified_at?: string | null;
          risk_category?: string;
          risk_expires_on?: string | null;
          risk_expiry_notified_for?: string | null;
          risk_score?: number;
          status?: Database["public"]["Enums"]["remediation_status"];
          tenant_id?: string;
          updated_at?: string;
          verified_at?: string | null;
          verified_run_id?: string | null;
        };
        Relationships: [
          {
            foreignKeyName: "fk_remediation_merged_into";
            columns: ["merged_into_task_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "remediation_tasks";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_accepted_by_fk";
            columns: ["accepted_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_asset_fk";
            columns: ["asset_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assets";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_assignee_fk";
            columns: ["assignee_user_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_first_run_fk";
            columns: ["first_run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_latest_run_fk";
            columns: ["latest_run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "remediation_tasks_item_code_fkey";
            columns: ["item_code"];
            isOneToOne: false;
            referencedRelation: "compliance_guidelines";
            referencedColumns: ["item_code"];
          },
          {
            foreignKeyName: "remediation_tasks_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "remediation_verified_run_fk";
            columns: ["verified_run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
        ];
      };
      report_jobs: {
        Row: {
          assessment_run_id: string;
          completed_at: string | null;
          current_step: string;
          error_message: string | null;
          progress_percentage: number;
          requested_at: string;
          requested_by: string | null;
          started_at: string | null;
          status: Database["public"]["Enums"]["report_job_status"];
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          assessment_run_id: string;
          completed_at?: string | null;
          current_step?: string;
          error_message?: string | null;
          progress_percentage?: number;
          requested_at?: string;
          requested_by?: string | null;
          started_at?: string | null;
          status?: Database["public"]["Enums"]["report_job_status"];
          tenant_id: string;
        };
        Update: {
          assessment_run_id?: string;
          completed_at?: string | null;
          current_step?: string;
          error_message?: string | null;
          progress_percentage?: number;
          requested_at?: string;
          requested_by?: string | null;
          started_at?: string | null;
          status?: Database["public"]["Enums"]["report_job_status"];
          tenant_id?: string;
        };
        Relationships: [
          {
            foreignKeyName: "report_jobs_requester_fk";
            columns: ["requested_by", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "report_jobs_run_fk";
            columns: ["assessment_run_id", "tenant_id"];
            isOneToOne: false;
            referencedRelation: "assessment_runs";
            referencedColumns: ["id", "tenant_id"];
          },
          {
            foreignKeyName: "report_jobs_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      report_settings: {
        Row: {
          classification: string;
          company_name: string | null;
          logo: string | null;
          logo_content_type: string | null;
          tenant_id: string;
          updated_at: string;
          updated_by: string | null;
        };
        ComputedFields: never;
        Insert: {
          classification?: string;
          company_name?: string | null;
          logo?: string | null;
          logo_content_type?: string | null;
          tenant_id: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Update: {
          classification?: string;
          company_name?: string | null;
          logo?: string | null;
          logo_content_type?: string | null;
          tenant_id?: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Relationships: [
          {
            foreignKeyName: "report_settings_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: true;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "report_settings_updated_by_fkey";
            columns: ["updated_by"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id"];
          },
        ];
      };
      risk_scoring_policies: {
        Row: {
          availability_weight: number;
          confidentiality_weight: number;
          created_at: string;
          critical_threshold: number;
          id: string;
          integrity_weight: number;
          tenant_id: string;
          updated_at: string;
          warning_threshold: number;
        };
        ComputedFields: never;
        Insert: {
          availability_weight?: number;
          confidentiality_weight?: number;
          created_at?: string;
          critical_threshold?: number;
          id?: string;
          integrity_weight?: number;
          tenant_id: string;
          updated_at?: string;
          warning_threshold?: number;
        };
        Update: {
          availability_weight?: number;
          confidentiality_weight?: number;
          created_at?: string;
          critical_threshold?: number;
          id?: string;
          integrity_weight?: number;
          tenant_id?: string;
          updated_at?: string;
          warning_threshold?: number;
        };
        Relationships: [
          {
            foreignKeyName: "risk_scoring_policies_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: true;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      tenants: {
        Row: {
          created_at: string;
          id: string;
          name: string;
          updated_at: string;
          zero_retention_enabled: boolean;
        };
        ComputedFields: never;
        Insert: {
          created_at?: string;
          id?: string;
          name: string;
          updated_at?: string;
          zero_retention_enabled?: boolean;
        };
        Update: {
          created_at?: string;
          id?: string;
          name?: string;
          updated_at?: string;
          zero_retention_enabled?: boolean;
        };
        Relationships: [];
      };
      users: {
        Row: {
          auth_user_id: string | null;
          created_at: string;
          email: string;
          failed_login_count: number;
          id: string;
          lock_reason: string | null;
          locked_at: string | null;
          must_change_password: boolean;
          name: string;
          password_changed_at: string | null;
          role: Database["public"]["Enums"]["user_role"];
          status: Database["public"]["Enums"]["user_status"];
          tenant_id: string;
          unlocked_at: string | null;
          updated_at: string;
          username: string | null;
        };
        ComputedFields: never;
        Insert: {
          auth_user_id?: string | null;
          created_at?: string;
          email: string;
          failed_login_count?: number;
          id?: string;
          lock_reason?: string | null;
          locked_at?: string | null;
          must_change_password?: boolean;
          name: string;
          password_changed_at?: string | null;
          role?: Database["public"]["Enums"]["user_role"];
          status?: Database["public"]["Enums"]["user_status"];
          tenant_id: string;
          unlocked_at?: string | null;
          updated_at?: string;
          username?: string | null;
        };
        Update: {
          auth_user_id?: string | null;
          created_at?: string;
          email?: string;
          failed_login_count?: number;
          id?: string;
          lock_reason?: string | null;
          locked_at?: string | null;
          must_change_password?: boolean;
          name?: string;
          password_changed_at?: string | null;
          role?: Database["public"]["Enums"]["user_role"];
          status?: Database["public"]["Enums"]["user_status"];
          tenant_id?: string;
          unlocked_at?: string | null;
          updated_at?: string;
          username?: string | null;
        };
        Relationships: [
          {
            foreignKeyName: "users_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: false;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
        ];
      };
      web_finding_steps: {
        Row: {
          description: string;
          id: string;
          image_path: string | null;
          ord: number;
          result_id: string;
          tenant_id: string;
        };
        ComputedFields: never;
        Insert: {
          description: string;
          id?: string;
          image_path?: string | null;
          ord: number;
          result_id: string;
          tenant_id: string;
        };
        Update: {
          description?: string;
          id?: string;
          image_path?: string | null;
          ord?: number;
          result_id?: string;
          tenant_id?: string;
        };
        Relationships: [];
      };
      web_findings: {
        Row: {
          assessment_run_id: string;
          note: string;
          page_menu: string;
          parameters: string;
          recheck_status: Database["public"]["Enums"]["item_status"] | null;
          rechecked_at: string | null;
          rechecked_by: string | null;
          remediation: string;
          result_id: string;
          summary: string;
          tenant_id: string;
          tool_names: string[];
          updated_at: string;
          updated_by: string;
          uris: string;
        };
        ComputedFields: never;
        Insert: {
          assessment_run_id: string;
          note?: string;
          page_menu?: string;
          parameters?: string;
          recheck_status?: Database["public"]["Enums"]["item_status"] | null;
          rechecked_at?: string | null;
          rechecked_by?: string | null;
          remediation?: string;
          result_id: string;
          summary?: string;
          tenant_id: string;
          tool_names?: string[];
          updated_at?: string;
          updated_by: string;
          uris?: string;
        };
        Update: {
          assessment_run_id?: string;
          note?: string;
          page_menu?: string;
          parameters?: string;
          recheck_status?: Database["public"]["Enums"]["item_status"] | null;
          rechecked_at?: string | null;
          rechecked_by?: string | null;
          remediation?: string;
          result_id?: string;
          summary?: string;
          tenant_id?: string;
          tool_names?: string[];
          updated_at?: string;
          updated_by?: string;
          uris?: string;
        };
        Relationships: [];
      };
      web_scan_jobs: {
        Row: {
          approval_doc_no: string;
          approver_name: string;
          assessment_run_id: string;
          cancelled_by: string | null;
          claimed_at: string | null;
          created_at: string;
          error: string | null;
          finished_at: string | null;
          id: string;
          items_drafted: number | null;
          items_skipped_judged: number | null;
          mode: string;
          requested_by: string;
          result_sha256: string | null;
          runner_id: string | null;
          status: string;
          targets: Json;
          tenant_id: string;
          test_env_confirmed: boolean;
          tool_version: string | null;
          window_end: string;
          window_start: string;
        };
        ComputedFields: never;
        Insert: {
          approval_doc_no: string;
          approver_name: string;
          assessment_run_id: string;
          cancelled_by?: string | null;
          claimed_at?: string | null;
          created_at?: string;
          error?: string | null;
          finished_at?: string | null;
          id?: string;
          items_drafted?: number | null;
          items_skipped_judged?: number | null;
          mode?: string;
          requested_by: string;
          result_sha256?: string | null;
          runner_id?: string | null;
          status?: string;
          targets: Json;
          tenant_id: string;
          test_env_confirmed?: boolean;
          tool_version?: string | null;
          window_end: string;
          window_start: string;
        };
        Update: {
          approval_doc_no?: string;
          approver_name?: string;
          assessment_run_id?: string;
          cancelled_by?: string | null;
          claimed_at?: string | null;
          created_at?: string;
          error?: string | null;
          finished_at?: string | null;
          id?: string;
          items_drafted?: number | null;
          items_skipped_judged?: number | null;
          mode?: string;
          requested_by?: string;
          result_sha256?: string | null;
          runner_id?: string | null;
          status?: string;
          targets?: Json;
          tenant_id?: string;
          test_env_confirmed?: boolean;
          tool_version?: string | null;
          window_end?: string;
          window_start?: string;
        };
        Relationships: [];
      };
      web_scan_runners: {
        Row: {
          created_at: string;
          created_by: string;
          id: string;
          last_seen_at: string | null;
          name: string;
          revoked_at: string | null;
          revoked_by: string | null;
          tenant_id: string;
          token_hash: string;
        };
        ComputedFields: never;
        Insert: {
          created_at?: string;
          created_by: string;
          id?: string;
          last_seen_at?: string | null;
          name: string;
          revoked_at?: string | null;
          revoked_by?: string | null;
          tenant_id: string;
          token_hash: string;
        };
        Update: {
          created_at?: string;
          created_by?: string;
          id?: string;
          last_seen_at?: string | null;
          name?: string;
          revoked_at?: string | null;
          revoked_by?: string | null;
          tenant_id?: string;
          token_hash?: string;
        };
        Relationships: [];
      };
      web_tool_imports: {
        Row: {
          assessment_run_id: string;
          created_at: string;
          file_name: string;
          file_sha256: string;
          id: string;
          imported_by: string | null;
          issues_filtered: number;
          issues_mapped: number;
          issues_out_of_scope: number;
          issues_total: number;
          issues_unmapped: number;
          items_drafted: number;
          items_skipped_judged: number;
          scan_job_id: string | null;
          tenant_id: string;
          tool: string;
          tool_version: string;
        };
        ComputedFields: never;
        Insert: {
          assessment_run_id: string;
          created_at?: string;
          file_name: string;
          file_sha256: string;
          id?: string;
          imported_by?: string | null;
          issues_filtered: number;
          issues_mapped: number;
          issues_out_of_scope: number;
          issues_total: number;
          issues_unmapped: number;
          items_drafted: number;
          items_skipped_judged: number;
          scan_job_id?: string | null;
          tenant_id: string;
          tool: string;
          tool_version?: string;
        };
        Update: {
          assessment_run_id?: string;
          created_at?: string;
          file_name?: string;
          file_sha256?: string;
          id?: string;
          imported_by?: string | null;
          issues_filtered?: number;
          issues_mapped?: number;
          issues_out_of_scope?: number;
          issues_total?: number;
          issues_unmapped?: number;
          items_drafted?: number;
          items_skipped_judged?: number;
          scan_job_id?: string | null;
          tenant_id?: string;
          tool?: string;
          tool_version?: string;
        };
        Relationships: [];
      };
      workspace_billing_plans: {
        Row: {
          asset_tier: string;
          created_at: string;
          max_assets_limit: number | null;
          plan_type: string;
          tenant_id: string;
          updated_at: string;
          updated_by: string | null;
        };
        ComputedFields: never;
        Insert: {
          asset_tier?: string;
          created_at?: string;
          max_assets_limit?: number | null;
          plan_type?: string;
          tenant_id: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Update: {
          asset_tier?: string;
          created_at?: string;
          max_assets_limit?: number | null;
          plan_type?: string;
          tenant_id?: string;
          updated_at?: string;
          updated_by?: string | null;
        };
        Relationships: [
          {
            foreignKeyName: "workspace_billing_plans_tenant_id_fkey";
            columns: ["tenant_id"];
            isOneToOne: true;
            referencedRelation: "tenants";
            referencedColumns: ["id"];
          },
          {
            foreignKeyName: "workspace_billing_plans_updated_by_fkey";
            columns: ["updated_by"];
            isOneToOne: false;
            referencedRelation: "users";
            referencedColumns: ["id"];
          },
        ];
      };
    };
    Views: {
      [_ in never]: never;
    };
    Functions: {
      cancel_web_scan: { Args: { p_job_id: string }; Returns: undefined };
      complete_consultant_review: {
        Args: {
          p_review_note?: string;
          p_run_id: string;
        };
        Returns: Json;
      };
      create_web_scan_runner: {
        Args: { p_name: string; p_tenant_id: string; p_token_hash: string };
        Returns: string;
      };
      get_consultant_review: {
        Args: {
          p_run_id: string;
        };
        Returns: Json;
      };
      request_web_scan: {
        Args: {
          p_approval_doc_no: string;
          p_approver_name: string;
          p_mode?: string;
          p_run_id: string;
          p_test_env_confirmed?: boolean;
          p_window_end: string;
          p_window_start: string;
        };
        Returns: string;
      };
      revoke_web_scan_runner: {
        Args: { p_runner_id: string };
        Returns: undefined;
      };
      runner_claim_web_scan: { Args: { p_token_hash: string }; Returns: Json };
      runner_finish_web_scan: {
        Args: {
          p_error: string;
          p_file_name: string;
          p_file_sha256: string;
          p_items: Json;
          p_job_id: string;
          p_stats: Json;
          p_token_hash: string;
          p_tool_version: string;
        };
        Returns: Json;
      };
      runner_web_scan_targets: {
        Args: { p_job_id: string; p_token_hash: string };
        Returns: Json;
      };
      account_create: {
        Args: {
          p_actor: string;
          p_email: string;
          p_name: string;
          p_role: Database["public"]["Enums"]["user_role"];
          p_username: string;
        };
        Returns: string;
      };
      account_discard: {
        Args: { p_actor: string; p_user_id: string };
        Returns: undefined;
      };
      account_link: {
        Args: { p_actor: string; p_auth_user_id: string; p_user_id: string };
        Returns: undefined;
      };
      account_reset_mfa: {
        Args: { p_actor: string; p_user_id: string };
        Returns: string;
      };
      account_reset_password: {
        Args: { p_actor: string; p_user_id: string };
        Returns: string;
      };
      account_set_active: {
        Args: { p_active: boolean; p_actor: string; p_user_id: string };
        Returns: string;
      };
      account_unlock: {
        Args: { p_actor: string; p_user_id: string };
        Returns: undefined;
      };
      account_update: {
        Args: {
          p_actor: string;
          p_email: string;
          p_name: string;
          p_role: Database["public"]["Enums"]["user_role"];
          p_user_id: string;
        };
        Returns: string;
      };
      add_authorized_messenger: {
        Args: { p_name: string; p_tenant_id: string };
        Returns: string;
      };
      asset_display_name: {
        Args: { a: Database["public"]["Tables"]["assets"]["Row"] };
        Returns: string;
      };
      append_assessment_upload: {
        Args: {
          p_logs: Json;
          p_run_id: string;
          p_sha256: string;
          p_tenant_id: string;
        };
        Returns: Json;
      };
      apply_item_override: {
        Args: {
          p_item_result_id: string;
          p_new_status: Database["public"]["Enums"]["item_status"];
          p_reason: string;
          p_run_id: string;
        };
        Returns: Json;
      };
      bundle_assets: {
        Args: { p_bundle_id: string };
        Returns: {
          asset_id: string;
          hostname: string;
          run_id: string;
          run_title: string;
        }[];
      };
      bundle_results: {
        Args: { p_bundle_id: string };
        Returns: Database["public"]["Tables"]["inspection_item_results"]["Row"][];
        SetofOptions: {
          from: "*";
          to: "inspection_item_results";
          isOneToOne: false;
          isSetofReturn: true;
        };
      };
      compare_bundle: {
        Args: { p_bundle_id: string };
        Returns: {
          asset_id: string;
          base_run_created_at: string | null;
          base_run_id: string | null;
          base_run_title: string | null;
          base_score: number | null;
          base_status: Database["public"]["Enums"]["item_status"] | null;
          change: string;
          hostname: string;
          ip_address: string;
          item_code: string;
          item_name: string;
          risk_level: Database["public"]["Enums"]["compliance_risk_level"];
          target_score: number | null;
          target_status: Database["public"]["Enums"]["item_status"] | null;
        }[];
      };
      delete_assessment_bundle: {
        Args: { p_bundle_id: string };
        Returns: undefined;
      };
      delete_assessment_run: {
        Args: { p_reason: string; p_run_id: string };
        Returns: Json;
      };
      get_bundle_overview: {
        Args: { p_bundle_id: string };
        Returns: {
          caution_count: number;
          critical_count: number;
          critical_threshold: number;
          good_count: number;
          max_risk_score: number;
          na_count: number;
          quarantined_logs: number;
          run_count: number;
          superseded_assets: number;
          total_assets: number;
          total_checks: number;
          vulnerable_count: number;
          warning_count: number;
          warning_threshold: number;
        }[];
      };
      isms_bundle_status: {
        Args: { p_bundle_id: string };
        Returns: {
          accepted_count: number;
          control_code: string;
          description: string;
          domain: string;
          good_count: number;
          item_count: number;
          na_count: number;
          name: string;
          overdue_count: number;
          sort_order: number;
          status: string;
          vulnerable_count: number;
        }[];
      };
      request_bundle_report_generation: {
        Args: { p_bundle_id: string; p_force?: boolean };
        Returns: Json;
      };
      save_assessment_bundle: {
        Args: {
          p_bundle_id: string | null;
          p_period_end: string;
          p_period_start: string;
          p_run_ids: string[];
          p_tenant_id: string;
          p_title: string;
        };
        Returns: string;
      };
      cancel_risk_request: {
        Args: { p_request_id: string };
        Returns: undefined;
      };
      compare_assessment_runs: {
        Args: { p_base_run_id: string; p_target_run_id: string };
        Returns: {
          asset_id: string;
          base_score: number;
          base_status: Database["public"]["Enums"]["item_status"];
          change: string;
          hostname: string;
          ip_address: string;
          item_code: string;
          item_name: string;
          risk_level: Database["public"]["Enums"]["compliance_risk_level"];
          target_score: number;
          target_status: Database["public"]["Enums"]["item_status"];
        }[];
      };
      complete_access_review: {
        Args: { p_note?: string; p_review_id: string };
        Returns: undefined;
      };
      decide_access_review_item: {
        Args: {
          p_decision: string;
          p_item_id: string;
          p_new_role?: Database["public"]["Enums"]["user_role"];
          p_reason?: string;
        };
        Returns: undefined;
      };
      decide_risk_acceptance: {
        Args: { p_approve: boolean; p_note?: string; p_request_id: string };
        Returns: undefined;
      };
      default_compare_base: { Args: { p_run_id: string }; Returns: string };
      get_accounts: {
        Args: { p_actor: string };
        Returns: {
          created_at: string;
          email: string;
          failed_login_count: number;
          id: string;
          is_self: boolean;
          last_login_at: string;
          lock_reason: string;
          locked: boolean;
          mfa_enabled: boolean;
          must_change_password: boolean;
          name: string;
          password_changed_at: string;
          role: Database["public"]["Enums"]["user_role"];
          status: Database["public"]["Enums"]["user_status"];
          username: string;
        }[];
      };
      get_assessment_progress: {
        Args: { p_run_id: string };
        Returns: {
          good_count: number;
          na_count: number;
          processed_assets: number;
          quarantined_logs: number;
          status: Database["public"]["Enums"]["assessment_status"];
          total_assets: number;
          total_checks: number;
          vulnerable_count: number;
        }[];
      };
      get_assessment_risk_summary: {
        Args: { p_run_id: string };
        Returns: {
          caution_count: number;
          critical_count: number;
          critical_threshold: number;
          max_risk_score: number;
          vulnerable_count: number;
          warning_count: number;
          warning_threshold: number;
        }[];
      };
      get_assessment_schedule: {
        Args: { p_tenant_id: string; p_today?: string };
        Returns: {
          asset_id: string;
          days_left: number;
          hostname: string;
          importance: number;
          interval_months: number;
          interval_source: string;
          ip_address: string;
          last_assessed_on: string;
          next_due_on: string;
          schedule_status: string;
        }[];
      };
      get_asset_overview: {
        Args: { p_tenant_id: string };
        Returns: {
          asset_id: string;
          asset_no: string;
          availability_score: number;
          checks: number;
          confidentiality_score: number;
          critical: number;
          department: string;
          hostname: string;
          integrity_score: number;
          ip_address: string;
          label: string;
          last_assessed_at: string;
          latest_run_id: string;
          latest_run_title: string;
          max_risk_score: number;
          os_type: Database["public"]["Enums"]["os_family"];
          os_version: string;
          tags: string[];
          vulnerable: number;
        }[];
      };
      get_audit_trail: {
        Args: {
          p_category?: string;
          p_from: string;
          p_limit?: number;
          p_offset?: number;
          p_tenant_id: string;
          p_to: string;
        };
        Returns: {
          actor_email: string;
          actor_name: string;
          category: string;
          detail: string;
          ip_address: string;
          occurred_at: string;
          target: string;
          total: number;
        }[];
      };
      get_dashboard_summary: { Args: { p_tenant_id: string }; Returns: Json };
      get_dbms_os_coverage: {
        Args: { p_tenant_id: string };
        Returns: {
          asset_id: string;
          coverage_status: string;
          hostname: string;
          ip_address: string | null;
          os_asset_id: string | null;
          os_hostname: string | null;
          os_last_assessed_at: string | null;
          os_type: string;
          os_type_matched: string | null;
        }[];
      };
      get_run_delete_check: { Args: { p_run_id: string }; Returns: Json };
      get_pc_overview: {
        Args: {
          p_department?: string;
          p_item?: string;
          p_since: string;
          p_tenant_id: string;
        };
        Returns: Json;
      };
      import_asset_register: {
        Args: {
          p_apply: boolean;
          p_file_name: string;
          p_kind: string;
          p_rows: Json;
          p_sheet_name: string;
          p_tenant_id: string;
        };
        Returns: Json;
      };
      import_web_tool_findings: {
        Args: {
          p_file_name: string;
          p_file_sha256: string;
          p_items: Json;
          p_run_id: string;
          p_stats: Json;
          p_tool: string;
          p_tool_version: string;
        };
        Returns: Json;
      };
      isms_control_status: {
        Args: { p_run_id: string };
        Returns: {
          accepted_count: number;
          control_code: string;
          description: string;
          domain: string;
          good_count: number;
          item_count: number;
          na_count: number;
          name: string;
          overdue_count: number;
          sort_order: number;
          status: string;
          vulnerable_count: number;
        }[];
      };
      isms_effective_mappings: {
        Args: { p_tenant_id: string };
        Returns: {
          control_code: string;
          is_default: boolean;
          item_code: string;
        }[];
      };
      login_lookup: {
        Args: { p_username: string };
        Returns: {
          auth_user_id: string;
          email: string;
          lock_reason: string;
          locked: boolean;
          status: Database["public"]["Enums"]["user_status"];
          user_id: string;
        }[];
      };
      list_deleted_runs: {
        Args: { p_limit?: number; p_offset?: number; p_tenant_id: string };
        Returns: {
          deleted_at: string;
          deleted_by_name: string;
          log_count: number;
          reason: string;
          removed_bundle_count: number;
          repointed_task_count: number;
          result_count: number;
          run_created_at: string;
          run_id: string;
          title: string;
          total: number;
        }[];
      };
      merge_assets: {
        Args: {
          p_apply: boolean;
          p_source_id: string;
          p_target_id: string;
          p_tenant_id: string;
        };
        Returns: Json;
      };
      password_reused: {
        Args: { p_auth_user_id: string; p_hmac: string };
        Returns: boolean;
      };
      purge_raw_diagnostic_data: {
        Args: { p_purge_reports?: boolean; p_run_id: string };
        Returns: Json;
      };
      record_access_event: {
        Args: {
          p_detail?: string;
          p_event: string;
          p_ip?: string;
          p_run_id?: string;
          p_tenant_id?: string;
          p_user_agent?: string;
        };
        Returns: number;
      };
      record_login_attempt: {
        Args: {
          p_ip?: string;
          p_success: boolean;
          p_user_agent?: string;
          p_user_id: string;
        };
        Returns: {
          failed_count: number;
          locked: boolean;
        }[];
      };
      record_login_success: {
        Args: { p_auth_user_id: string; p_ip?: string; p_user_agent?: string };
        Returns: {
          failed_since: number;
          previous_at: string;
          previous_ip: string;
        }[];
      };
      record_password_change: {
        Args: { p_auth_user_id: string; p_hmac: string };
        Returns: undefined;
      };
      register_assessment_upload: {
        Args: {
          p_allow_duplicate?: boolean;
          p_logs: Json;
          p_run_id: string;
          p_sha256: string;
          p_tenant_id: string;
          p_title: string;
        };
        Returns: Json;
      };
      register_remediation_evidence: {
        Args: {
          p_content_type?: string;
          p_file_name?: string;
          p_note?: string;
          p_sha256?: string;
          p_storage_path?: string;
          p_task_id: string;
        };
        Returns: string;
      };
      remove_authorized_messenger: {
        Args: { p_id: string; p_tenant_id: string };
        Returns: undefined;
      };
      request_remediation_report: {
        Args: { p_period_start: string; p_tenant_id: string };
        Returns: Json;
      };
      request_report_generation: {
        Args: { p_force?: boolean; p_run_id: string };
        Returns: Json;
      };
      request_risk_acceptance: {
        Args: {
          p_compensating_control: string;
          p_expires_on: string;
          p_reason: string;
          p_task_id: string;
        };
        Returns: string;
      };
      request_remediation_summary: {
        Args: { p_result_id: string };
        Returns: string;
      };
      request_run_remediation_summaries: {
        Args: { p_regenerate?: boolean; p_run_id: string };
        Returns: Json;
      };
      save_billing_plan: {
        Args: {
          p_asset_tier: string;
          p_plan_type: string;
          p_tenant_id: string;
        };
        Returns: Json;
      };
      save_llm_settings: {
        Args: {
          p_commercial_model: string;
          p_daily_limit: number;
          p_isolated_endpoint: string;
          p_isolated_model: string;
          p_mode: string;
          p_send_evidence: boolean;
          p_tenant_id: string;
        };
        Returns: undefined;
      };
      save_report_settings: {
        Args: {
          p_classification: string;
          p_company_name: string;
          p_tenant_id: string;
        };
        Returns: undefined;
      };
      save_risk_policy: {
        Args: {
          p_availability_weight: number;
          p_confidentiality_weight: number;
          p_critical_threshold: number;
          p_integrity_weight: number;
          p_tenant_id: string;
          p_warning_threshold: number;
        };
        Returns: Json;
      };
      save_schedule_policy: {
        Args: {
          p_high_min_importance: number;
          p_high_months: number;
          p_low_max_importance: number;
          p_low_months: number;
          p_medium_months: number;
          p_tenant_id: string;
        };
        Returns: undefined;
      };
      set_asset_environment: {
        Args: { p_asset_id: string; p_environment: string };
        Returns: string;
      };
      set_asset_schedule: {
        Args: {
          p_asset_id: string;
          p_excluded?: boolean;
          p_interval_months?: number;
        };
        Returns: undefined;
      };
      set_isms_mapping: {
        Args: {
          p_control_codes?: string[];
          p_item_code: string;
          p_reset?: boolean;
          p_tenant_id: string;
        };
        Returns: undefined;
      };
      set_report_logo: {
        Args: { p_logo_base64?: string; p_tenant_id: string };
        Returns: string;
      };
      start_access_review: { Args: { p_tenant_id: string }; Returns: string };
      complete_web_assessment: { Args: { p_run_id: string }; Returns: Json };
      create_web_assessment: {
        Args: { p_asset_ids: string[]; p_tenant_id: string; p_title: string };
        Returns: string;
      };
      save_web_finding: {
        Args: {
          p_note?: string;
          p_page_menu?: string;
          p_parameters?: string;
          p_remediation?: string;
          p_result_id: string;
          p_status: Database["public"]["Enums"]["item_status"];
          p_steps?: Json;
          p_summary?: string;
          p_uris?: string;
        };
        Returns: undefined;
      };
      set_web_assessment_target: {
        Args: { p_asset_id: string; p_include: boolean; p_run_id: string };
        Returns: undefined;
      };
      set_web_recheck: {
        Args: {
          p_result_id: string;
          p_status: Database["public"]["Enums"]["item_status"] | null;
        };
        Returns: undefined;
      };
      upsert_webapp_asset: {
        Args: {
          p_ip?: string;
          p_service_name?: string;
          p_tenant_id: string;
          p_url: string;
        };
        Returns: string;
      };
      update_asset_importance: {
        Args: {
          p_asset_id: string;
          p_availability: number;
          p_confidentiality: number;
          p_integrity: number;
        };
        Returns: Json;
      };
      update_asset_ip: {
        Args: { p_asset_id: string; p_ip_address: string };
        Returns: Json;
      };
      update_asset_label: {
        Args: { p_asset_id: string; p_label: string; p_tags: string[] };
        Returns: Json;
      };
      update_remediation_task: {
        Args: {
          p_assignee_user_id?: string;
          p_clear_assignee?: boolean;
          p_due_date?: string;
          p_note?: string;
          p_reason?: string;
          p_status?: Database["public"]["Enums"]["remediation_status"];
          p_task_id: string;
        };
        Returns: Json;
      };
      void_remediation_evidence: {
        Args: { p_evidence_id: string; p_reason: string };
        Returns: undefined;
      };
    };
    Enums: {
      assessment_status:
        "queued" | "parsing" | "scoring" | "rendering" | "completed" | "failed";
      compliance_category:
        | "account_management"
        | "directory_file_management"
        | "service_management"
        | "patch_management"
        | "log_management"
        | "security_management"
        | "access_management"
        | "option_management"
        | "function_management"
        | "privilege_management"
        | "virtual_resource_management"
        | "operation_management"
        | "web_application";
      compliance_risk_level: "high" | "medium" | "low";
      item_status: "good" | "vulnerable" | "na";
      os_family:
        | "linux"
        | "windows"
        | "oracle"
        | "mssql"
        | "apache"
        | "tomcat"
        | "iis"
        | "jeus"
        | "webtob"
        | "cisco"
        | "mysql"
        | "mariadb"
        | "postgresql"
        | "fortigate"
        | "paloalto"
        | "aix"
        | "hpux"
        | "solaris"
        | "aws"
        | "azure"
        | "ncp"
        | "oci"
        | "windows_pc"
        | "tibero"
        | "altibase"
        | "db2"
        | "cubrid"
        | "webapp";
      parsing_status: "success" | "partial_error" | "failed";
      remediation_status:
        | "open"
        | "in_progress"
        | "fixed_pending"
        | "verified"
        | "risk_accepted"
        | "merged";
      report_format: "docx" | "pdf" | "hwpx";
      report_job_status: "queued" | "rendering" | "completed" | "failed";
      report_type: "detailed" | "summary" | "risk_plan" | "isms" | "web";
      user_role: "owner" | "operator" | "viewer";
      user_status: "active" | "invited" | "suspended";
    };
    CompositeTypes: {
      [_ in never]: never;
    };
  };
};

type DatabaseWithoutInternals = Omit<Database, "__InternalSupabase">;

type DefaultSchema = DatabaseWithoutInternals[Extract<
  keyof Database,
  "public"
>];

export type Tables<
  DefaultSchemaTableNameOrOptions extends
    | keyof (DefaultSchema["Tables"] & DefaultSchema["Views"])
    | { schema: keyof DatabaseWithoutInternals },
  TableName extends (DefaultSchemaTableNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals;
  }
    ? keyof (DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"] &
        DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Views"])
    : never) = never,
> = DefaultSchemaTableNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals;
}
  ? (DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"] &
      DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Views"])[TableName] extends {
      Row: infer R;
    }
    ? R
    : never
  : DefaultSchemaTableNameOrOptions extends keyof (DefaultSchema["Tables"] &
        DefaultSchema["Views"])
    ? (DefaultSchema["Tables"] &
        DefaultSchema["Views"])[DefaultSchemaTableNameOrOptions] extends {
        Row: infer R;
      }
      ? R
      : never
    : never;

export type TablesInsert<
  DefaultSchemaTableNameOrOptions extends
    keyof DefaultSchema["Tables"] | { schema: keyof DatabaseWithoutInternals },
  TableName extends (DefaultSchemaTableNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals;
  }
    ? keyof DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"]
    : never) = never,
> = DefaultSchemaTableNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals;
}
  ? DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"][TableName] extends {
      Insert: infer I;
    }
    ? I
    : never
  : DefaultSchemaTableNameOrOptions extends keyof DefaultSchema["Tables"]
    ? DefaultSchema["Tables"][DefaultSchemaTableNameOrOptions] extends {
        Insert: infer I;
      }
      ? I
      : never
    : never;

export type TablesUpdate<
  DefaultSchemaTableNameOrOptions extends
    keyof DefaultSchema["Tables"] | { schema: keyof DatabaseWithoutInternals },
  TableName extends (DefaultSchemaTableNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals;
  }
    ? keyof DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"]
    : never) = never,
> = DefaultSchemaTableNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals;
}
  ? DatabaseWithoutInternals[DefaultSchemaTableNameOrOptions["schema"]]["Tables"][TableName] extends {
      Update: infer U;
    }
    ? U
    : never
  : DefaultSchemaTableNameOrOptions extends keyof DefaultSchema["Tables"]
    ? DefaultSchema["Tables"][DefaultSchemaTableNameOrOptions] extends {
        Update: infer U;
      }
      ? U
      : never
    : never;

export type Enums<
  DefaultSchemaEnumNameOrOptions extends
    keyof DefaultSchema["Enums"] | { schema: keyof DatabaseWithoutInternals },
  EnumName extends (DefaultSchemaEnumNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals;
  }
    ? keyof DatabaseWithoutInternals[DefaultSchemaEnumNameOrOptions["schema"]]["Enums"]
    : never) = never,
> = DefaultSchemaEnumNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals;
}
  ? DatabaseWithoutInternals[DefaultSchemaEnumNameOrOptions["schema"]]["Enums"][EnumName]
  : DefaultSchemaEnumNameOrOptions extends keyof DefaultSchema["Enums"]
    ? DefaultSchema["Enums"][DefaultSchemaEnumNameOrOptions]
    : never;

export type CompositeTypes<
  PublicCompositeTypeNameOrOptions extends
    | keyof DefaultSchema["CompositeTypes"]
    | { schema: keyof DatabaseWithoutInternals },
  CompositeTypeName extends (PublicCompositeTypeNameOrOptions extends {
    schema: keyof DatabaseWithoutInternals;
  }
    ? keyof DatabaseWithoutInternals[PublicCompositeTypeNameOrOptions["schema"]]["CompositeTypes"]
    : never) = never,
> = PublicCompositeTypeNameOrOptions extends {
  schema: keyof DatabaseWithoutInternals;
}
  ? DatabaseWithoutInternals[PublicCompositeTypeNameOrOptions["schema"]]["CompositeTypes"][CompositeTypeName]
  : PublicCompositeTypeNameOrOptions extends keyof DefaultSchema["CompositeTypes"]
    ? DefaultSchema["CompositeTypes"][PublicCompositeTypeNameOrOptions]
    : never;

export const Constants = {
  public: {
    Enums: {
      assessment_status: [
        "queued",
        "parsing",
        "scoring",
        "rendering",
        "completed",
        "failed",
      ],
      compliance_category: [
        "account_management",
        "directory_file_management",
        "service_management",
        "patch_management",
        "log_management",
        "security_management",
        "access_management",
        "option_management",
        "function_management",
        "privilege_management",
        "virtual_resource_management",
        "operation_management",
        "web_application",
      ],
      compliance_risk_level: ["high", "medium", "low"],
      item_status: ["good", "vulnerable", "na"],
      os_family: [
        "linux",
        "windows",
        "oracle",
        "mssql",
        "apache",
        "tomcat",
        "iis",
        "jeus",
        "webtob",
        "cisco",
        "mysql",
        "mariadb",
        "postgresql",
        "fortigate",
        "paloalto",
        "aix",
        "hpux",
        "solaris",
        "aws",
        "azure",
        "ncp",
        "oci",
        "windows_pc",
        "tibero",
        "altibase",
        "db2",
        "cubrid",
        "webapp",
      ],
      parsing_status: ["success", "partial_error", "failed"],
      remediation_status: [
        "open",
        "in_progress",
        "fixed_pending",
        "verified",
        "risk_accepted",
        "merged",
      ],
      report_format: ["docx", "pdf", "hwpx"],
      report_job_status: ["queued", "rendering", "completed", "failed"],
      report_type: ["detailed", "summary", "risk_plan", "isms", "web"],
      user_role: ["owner", "operator", "viewer"],
      user_status: ["active", "invited", "suspended"],
    },
  },
} as const;
